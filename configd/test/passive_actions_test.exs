defmodule GaoSense.Configd.PassiveActionsTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{
    ActionRegistry,
    Actions,
    Filter,
    ImpactRegistry,
    Import,
    Passive,
    Protocol,
    Services
  }

  @moduletag :tmp_dir
  @id "22bdc2c9-195b-460a-8213-bee40b418802"
  @xml """
  <opnsense>
    <interfaces>
      <wan><if>igb0</if><enable/><blockbogons/></wan>
      <lan><if>igb1</if></lan>
    </interfaces>
    <dnsmasq><enable>1</enable><hosts><host>private</host></hosts></dnsmasq>
    <ca><refid>root</refid></ca>
    <cert><caref>unknown</caref><prv>private</prv></cert>
    <OPNsense>
      <unboundplus>
        <general><enabled>1</enabled></general><hosts><host><enabled>1</enabled></host></hosts>
        <dnsbl><blocklist><enabled>1</enabled><blocklists>private,private</blocklists></blocklist>
        <blocklist><enabled>0</enabled></blocklist></dnsbl>
      </unboundplus>
      <Firewall><Alias><geoip><url>private</url></geoip>
        <aliases><alias><type>geoip</type></alias><alias><type>urltable</type></alias>
        <alias><enabled>0</enabled><type>url</type></alias></aliases>
      </Alias></Firewall>
      <TrafficShaper><pipes><pipe><enabled>0</enabled></pipe></pipes>
        <queues><queue><enabled>1</enabled></queue></queues>
        <rules><rule><enabled>1</enabled></rule></rules></TrafficShaper>
    </OPNsense>
  </opnsense>
  """

  setup %{tmp_dir: dir} do
    passive = for n <- ActionRegistry.names(), ActionRegistry.lookup(n).handler == :passive, do: n
    previews = Enum.map(ImpactRegistry.definitions(), &elem(&1, 0))

    for name <- passive ++ previews do
      %{source: file, options: options} = ActionRegistry.lookup(name)
      [_, section] = String.split(name, ".", parts: 2)
      fields = Enum.map_join(options, "\n", fn {k, v} -> "#{k}:#{v}" end)
      File.write!(Path.join(dir, file), "[#{section}]\n#{fields}\n", [:append])
    end

    {:ok, definitions} = Import.inventory(dir)
    %{defs: definitions, passive: passive, previews: previews}
  end

  test "native reads require matching definitions, previews stay local and neither grants service control",
       ctx do
    assert length(ctx.passive) == 20 and length(ctx.previews) == 20
    file = Path.join(ctx.tmp_dir, "catalog.json")
    assert {:ok, _} = Import.publish(@xml, ctx.tmp_dir, file)
    no_read = fn _ -> flunk("must not probe") end

    for {name, row} <- ctx.defs do
      refute Services.authorized?(name, row)
      assert :catalog == Actions.mode(name, %{row | source: "actions_other.conf"})

      for key <- ~w(command parameters type allowed_groups errors environment cache_ttl) do
        altered = %{row | options: Map.put(row.options, key, "changed")}
        assert :catalog == Actions.mode(name, altered)

        assert {:error, :denied} =
                 Filter.invoke(name, [], Map.put(ctx.defs, name, altered), no_read)
      end

      assert {:error, :invalid_parameters} = Filter.invoke(name, ["../test"], ctx.defs, no_read)
      assert {:error, :invalid_parameters} = Passive.invoke(name, ["../test"], no_read)

      error =
        if name in ctx.passive do
          assert Actions.mode(name, row) == :native
          refute Map.has_key?(row.options, "allowed_groups")
          "invalid_parameters"
        else
          assert Actions.mode(name, row) == :local
          "local_only"
        end

      assert [1, "error", ^error] =
               Protocol.handle(JSON.encode!([1, "compat.invoke", name, ["../test"]]), file)
               |> JSON.decode!()
    end
  end

  @header "address,hwaddr,valid_lifetime,expire,subnet_id,state,hostname\n"

  test "Kea memfiles merge compacted and current data, respect tombstones and hide identities" do
    read = fn
      {:memfile, :inet} ->
        [
          @header <> "192.0.2.1,private,30,80,1,0,private\n192.0.2.2,private,20,90,2,0,private\n",
          @header <> "192.0.2.1,private,0,100,1,0,private\n192.0.2.2,private,60,110,2,0,private\n"
        ]

      {:memfile, :inet6} ->
        [
          "address,duid,valid_lifetime,expire,subnet_id,state,lease_type,prefix_len\n2001:db8::,private,30,80,1,0,2,56\n"
        ]

      :leases ->
        "1700000000 00:11:22:33:44:55 192.0.2.3 private private\n"
    end

    assert {:ok, %{source: :memfile, records: [%{address: "192.0.2.2", expire: 110}]} = v4} =
             Passive.invoke("kea.list.leases4", [], read)

    assert {:ok, %{source: :memfile, records: [%{address: "2001:db8::", prefix_len: 56}]} = v6} =
             Passive.invoke("kea.list.leases6", [], read)

    refute JSON.encode!([v4, v6]) =~ "private"
    assert {:ok, %{records: [row]}} = Passive.invoke("dnsmasq.list.leases", [], read)
    assert row == %{address: "192.0.2.3", expire: 1_700_000_000}
  end

  test "Kea rejects partial writes, shifted fields, duplicate columns and wrong family without opening a socket" do
    for raw <- [
          @header <> "2001:db8::1,private,30,80,1,0,private\n",
          @header <> "192.0.2.1,private,30,80,1,0,private,text\n",
          "address,address,valid_lifetime,expire,subnet_id,state\n"
        ] do
      assert {:error, :invalid_response} =
               Passive.invoke("kea.list.leases4", [], fn {:memfile, :inet} -> [raw] end)
    end

    assert {:error, :unavailable} =
             Passive.invoke("kea.list.leases4", [], fn {:memfile, :inet} ->
               [@header <> "192."]
             end)

    assert {:error, :unavailable} =
             Passive.invoke("kea.list.leases6", [], fn {:memfile, :inet6} ->
               throw(:unavailable)
             end)
  end

  test "link and pending assignment reviews distinguish missing devices, disabled ports and address families",
       %{defs: d} do
    assert %{assignments: ["wan"], blocker: nil} = preview(d, "interface.linkup.start", ["igb0"])
    assert %{blocker: :disabled} = preview(d, "interface.linkup.stop", ["igb1"])
    assert %{blocker: :unassigned} = preview(d, "interface.linkup.stop", ["igb2"])
    assert %{matching_addresses: 1} = preview(d, "interface.newip", ["igb0"])

    assert %{matching_addresses: 0, blocker: :missing_address} =
             preview(d, "interface.newipv6", ["igb0"])

    assert %{
             pending: [%{operation: "relink", blocker: :missing_device}, %{operation: "delete"}],
             unmatched: 1
           } = preview(d, "interface.apply")
  end

  test "config reviews distinguish enabled dependents and suppress download URLs and private keys",
       %{defs: d} do
    assert %{unbound: true, dnsmasq: true, unbound_hosts: 1, dnsmasq_hosts: 1} =
             preview(d, "dns.reload")

    assert %{configured: 2, enabled: 1, custom_sources: 2} = preview(d, "unbound.dnsbl")
    assert %{remote: 1, geoip: 1, enabled: 2} = preview(d, "filter.refresh_aliases")
    assert %{dependent_aliases: 1, source_configured: true} = preview(d, "filter.update.geoip")

    assert %{protected_interfaces: ["wan"], scheduled: true} =
             preview(d, "filter.schedule.bogons")

    assert %{protected_interfaces: ["wan"], scheduled: false} = preview(d, "filter.update.bogons")
    assert %{component: :ipfw, rules: 1} = preview(d, "ipfw.reload")

    assert %{component: :dnctl, pipes: 0, queues: 1, queue_dependencies_missing: true} =
             preview(d, "shaper.reload")

    assert %{authorities: 1, certificates: 1, missing_ca: 1} =
             preview(d, "system.trust.configure")
  end

  test "job, flow and CRL previews use metadata only, count only matching outputs", %{defs: d} do
    for kind <- ~w(capture ping), op <- ~w(start stop) do
      assert %{existing_outputs: 1, bytes: 50, operation: ^op, configured: true} =
               preview(d, "interface.#{kind}.#{op}", [@id])

      assert %{blocker: :unknown_job} =
               preview(d, "interface.#{kind}.#{op}", [String.upcase(@id)])
    end

    assert %{databases: 1, bytes: 50} = preview(d, "netflow.aggregate.repair")

    assert %{candidate_certificates: 2, managed_crls: 1, bytes: 50} =
             preview(d, "system.trust.download_crls")
  end

  defp preview(defs, action, args \\ []) do
    read = fn
      :xml ->
        @xml

      :devices ->
        %{"igb0" => ["192.0.2.3"]}

      :pending_interfaces ->
        ~s({"wan":{"pending_action":"relink","pending_if":"igb3"},"lan":{"pending_action":"delete"},"missing":{}})

      {:retention, key} ->
        names =
          case key do
            :local_trust ->
              ["private.crt", "ca-crl-upd-opn-#{String.duplicate("a", 64)}.crl"]

            :system_trust ->
              ["private.pem"]

            :flows ->
              ["private.sqlite", "private.sqlite-wal"]

            kind when kind in [:ping, :capture] ->
              ["#{@id}.json", "#{@id}.log", "#{@id}_em0.pcap", "private"]
          end

        Enum.map(names, &%{name: &1, size: 50})
    end

    assert {:ok, %{preview: true, action: ^action} = result} =
             Filter.invoke(action, args, defs, read)

    refute JSON.encode!(result) =~ "private"
    result
  end
end
