defmodule GaoSense.Configd.LiveAdaptersTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.{KeaLive, LiveCommand, PrivateFiles, ServiceProfile, UnboundLive}
  import GaoSense.Configd.PFPreviewCLI, only: [digest: 1]

  @moduletag :tmp_dir
  @xml """
  <opnsense><interfaces><lan><enable/><if>vtnet0</if>
  <ipaddr>192.168.1.9</ipaddr><subnet>24</subnet></lan></interfaces></opnsense>
  """
  @dns %{
    "hosts" => [%{"domain" => "edge.example.test", "address" => "192.168.1.42", "ttl" => "60"}],
    "forwards" => [%{"domain" => "lab.example.org", "address" => "192.168.1.11"}]
  }

  setup %{tmp_dir: dir} do
    uid = File.stat!(dir).uid

    check = fn "kea", path ->
      send(self(), {:parsed, File.read!(path)})
      :ok
    end

    sub = %{uid: uid, dir: dir, read: fn -> {:ok, @xml} end, check: check}
    {:ok, %{content: dns}} = ServiceProfile.render("unbound", @dns, @xml)
    %{sub: sub, dns: dns, dhcp: dhcp("3600")}
  end

  defp dhcp(lease) do
    fields = %{
      "interface" => "lan",
      "start" => "192.168.1.210",
      "end" => "192.168.1.229",
      "lease" => lease,
      "dns" => "192.168.1.9"
    }

    {:ok, %{content: body}} = ServiceProfile.render("kea", fields, @xml)
    body
  end

  defp unbound(sub) do
    run = fn
      {:unbound, "context"} ->
        {:ok, Process.get(:base, "parent")}

      {:unbound, "current"} ->
        {:ok, Process.get(:runtime, "absent")}

      {:unbound, "check"} ->
        Process.get(:check, {:ok, ""})

      {:unbound, "reload"} ->
        send(self(), :reload)
        Process.put(:served, Process.get(:runtime))
        {:ok, ""}

      {:unbound, "zones"} ->
        extra =
          if Process.get(:served) != nil and Process.get(:served) == Process.get(:expected_block),
            do: "ads.example.test. always_nxdomain\n",
            else: ""

        {:ok, Process.get(:zones, "localhost. static\n" <> extra)}

      {:unbound, "hosts"} ->
        send(self(), :hosts_checked)
        {:ok, Process.delete(:stale_hosts) || Process.get(:hosts, "")}

      {:unbound, "forwards"} ->
        zones = if Process.get(:served), do: "lab.example.org. IN forward 192.168.1.11", else: ""
        {:ok, Process.get(:forwards, zones)}

      {:unbound, "remove"} ->
        Process.delete(:runtime)
        {:ok, ""}

      :unbound_group ->
        {:ok, to_string(File.stat!(sub.dir).gid)}

      {:install, path} ->
        assert Bitwise.band(File.stat!(path).mode, 0o777) == 0o640
        Process.put(:runtime, digest(File.read!(path)))
        {:ok, ""}
    end

    query = fn
      "localhost.", :a ->
        ["127.0.0.1"]

      "edge.example.test.", :aaaa ->
        send(self(), :record_aaaa)
        Process.get(:answer_v6, ["2001:db8::77"])

      "edge.example.test.", :a ->
        send(self(), :record_query)
        Process.get(:answer, ["192.168.1.42"])
    end

    Map.put(sub, :unbound, %{dir: sub.dir, run: run, authorize: fn -> :ok end, query: query})
  end

  test "Unbound installs one private boot fragment, reloads as the service and checks both kinds of record",
       %{sub: sub, dns: dns} do
    sub = unbound(sub)
    assert {:ok, context} = UnboundLive.preflight(sub, "", dns, @xml)
    assert :ok = UnboundLive.activate(sub, "", dns, context)
    assert_received :reload
    assert_received :record_query
    assert {:ok, ^dns} = PrivateFiles.read(Path.join(sub.dir, "gaosense.conf"), sub.uid, 16_384)
    assert Process.get(:runtime) == digest(dns)
    Process.put(:answer, ["192.168.1.43"])
    assert {:error, :unavailable} = UnboundLive.preflight(sub, dns, dns, @xml)
    Process.delete(:answer)
    Process.put(:forwards, "lab.example.org. IN forward 192.168.1.12")
    assert {:error, :unavailable} = UnboundLive.preflight(sub, dns, dns, @xml)
    Process.delete(:forwards)
    assert :ok = UnboundLive.rollback(sub, "", dns)
    refute Process.get(:runtime)
    assert UnboundLive.observed(sub, "") == :ok
    Process.put(:runtime, digest(dns))
    assert UnboundLive.observed(sub, "") == :drift
    assert File.ls!(sub.dir) == []
  end

  test "IPv6 forwarding must be visible in the live resolver", %{sub: sub} do
    sub = unbound(sub)

    params = %{
      @dns
      | "forwards" => [%{"domain" => "lab.example.org", "address" => "2001:db8::11"}]
    }

    {:ok, %{content: new}} = ServiceProfile.render("unbound", params, @xml)
    assert {:ok, context} = UnboundLive.preflight(sub, "", new, @xml)
    Process.put(:forwards, "lab.example.org. IN forward 2001:db8::11")
    assert :ok = UnboundLive.activate(sub, "", new, context)
    Process.put(:forwards, "lab.example.org. IN forward 2001:db8::22")
    assert {:error, :unavailable} = UnboundLive.preflight(sub, new, new, @xml)
  end

  test "AAAA requires a live answer and rollback checks the removed family separately", %{
    sub: sub,
    dns: old
  } do
    sub = unbound(sub)
    [v4] = @dns["hosts"]

    {:ok, %{content: new}} =
      ServiceProfile.render(
        "unbound",
        %{@dns | "hosts" => [v4, %{v4 | "address" => "2001:db8::77"}]},
        @xml
      )

    assert {:ok, context} = UnboundLive.preflight(sub, "", new, @xml)
    assert :ok = UnboundLive.activate(sub, "", new, context)
    assert_received :record_aaaa
    Process.put(:answer_v6, [])
    assert {:error, :unavailable} = UnboundLive.preflight(sub, new, new, @xml)
    Process.put(:stale_hosts, "EDGE.example.test. 60 IN AAAA 2001:0db8:0:0:0:0:0:77")
    Process.put(:hosts, "edge.example.test. 60 IN A 192.168.1.42")
    assert :ok = UnboundLive.rollback(sub, old, new)
    assert_received :hosts_checked
    assert_received :hosts_checked
    Process.delete(:hosts)
    assert :ok = UnboundLive.rollback(sub, "", old)
  end

  test "Unbound refuses foreign child or duplicate zones and proves active and retired blocks", %{
    sub: sub,
    dns: dns
  } do
    sub = unbound(sub)

    {:ok, %{content: blocked}} =
      ServiceProfile.render(
        "unbound",
        Map.put(@dns, "blocked", [%{"domain" => "ads.example.test"}]),
        @xml
      )

    Process.put(:expected_block, digest(blocked))
    assert {:ok, first} = UnboundLive.preflight(sub, "", dns, @xml)
    assert :ok = UnboundLive.activate(sub, "", dns, first)

    for invalid <- ["", "x.ads.example.test. static", "ads.example.test. always_nxdomain", "bad"] do
      Process.put(:zones, invalid)
      assert {:error, _} = UnboundLive.preflight(sub, dns, blocked, @xml)
    end

    Process.delete(:zones)
    assert {:ok, context} = UnboundLive.preflight(sub, dns, blocked, @xml)
    assert :ok = UnboundLive.activate(sub, dns, blocked, context)
    Process.put(:zones, "localhost. static\n")
    assert {:error, _} = UnboundLive.preflight(sub, blocked, dns, @xml)
    Process.delete(:zones)
    assert {:ok, context} = UnboundLive.preflight(sub, blocked, dns, @xml)
    assert :ok = UnboundLive.activate(sub, blocked, dns, context)
    assert UnboundLive.blocks_active?(sub, blocked, dns)
    assert :ok = UnboundLive.rollback(sub, blocked, dns)
    refute UnboundLive.blocks_active?(sub, blocked, dns)
    assert :ok = UnboundLive.rollback(sub, dns, blocked)
  end

  test "Unbound withdrawal verifies both copies and rejects surviving records and forwarders",
       %{sub: sub, dns: dns} do
    sub = unbound(sub)
    assert {:ok, start} = UnboundLive.preflight(sub, "", dns, @xml)
    assert :ok = UnboundLive.activate(sub, "", dns, start)
    refute UnboundLive.withdrawn?(sub, dns, @xml)
    assert {:ok, withdraw} = UnboundLive.preflight(sub, dns, "", @xml)
    assert :ok = UnboundLive.activate(sub, dns, "", withdraw)
    assert UnboundLive.withdrawn?(sub, dns, @xml)
    refute File.exists?(Path.join(sub.dir, "gaosense.conf"))
    refute Process.get(:runtime)
    Process.put(:hosts, "edge.example.test. 60 IN A 192.168.1.42")
    refute UnboundLive.withdrawn?(sub, dns, @xml)
    Process.delete(:hosts)
    Process.put(:forwards, "lab.example.org. IN forward 192.168.1.11")
    refute UnboundLive.withdrawn?(sub, dns, @xml)
    Process.delete(:forwards)
    assert :ok = UnboundLive.rollback(sub, dns, "")
    assert :ok = UnboundLive.observed(sub, dns)
  end

  test "the live Unbound parent, boot copy and runtime copy are all checked",
       %{sub: sub, dns: dns} do
    sub = unbound(sub)
    assert {:ok, context} = UnboundLive.preflight(sub, "", dns, @xml)
    Process.put(:base, "drift")
    assert {:error, :unconfirmed} = UnboundLive.activate(sub, "", dns, context)
    assert File.ls!(sub.dir) == []
    Process.put(:runtime, digest("foreign"))
    assert {:error, :stale_preview} = UnboundLive.preflight(sub, "", dns, @xml)
    assert {:error, :unconfirmed} = UnboundLive.rollback(sub, "", dns)
    assert Process.get(:runtime) == digest("foreign")
    refute_received :reload
    Process.delete(:runtime)
    File.ln_s!("/etc/hosts", Path.join(sub.dir, "gaosense.conf"))
    assert {:error, :storage} = UnboundLive.preflight(sub, "", dns, @xml)
    assert {:error, :storage} = LiveCommand.run({:install, "/etc/hosts"})
  end

  test "interrupted mirror copy and failed running checker restore absent or previous bytes",
       %{sub: sub, dns: dns} do
    sub = unbound(sub)
    assert {:ok, context} = UnboundLive.preflight(sub, "", dns, @xml)
    assert :ok = UnboundLive.activate(sub, "", dns, context)
    edited = String.replace(dns, "60 IN", "120 IN")
    assert {:ok, context} = UnboundLive.preflight(sub, dns, edited, @xml)
    Process.put(:check, {:error, :validation_failed})
    assert {:error, :unconfirmed} = UnboundLive.activate(sub, dns, edited, context)
    Process.delete(:check)
    assert :ok = UnboundLive.rollback(sub, dns, edited)
    assert Process.get(:served) == digest(dns)
    Process.delete(:runtime)
    assert :ok = UnboundLive.rollback(sub, "", dns)
    assert :ok = UnboundLive.rollback(sub, "", dns)
    assert File.ls!(sub.dir) == []
  end

  defp kea(sub) do
    run = fn
      :kea_process ->
        {:ok, Process.get(:pid, "")}

      :dhcp ->
        {:ok, Process.get(:listeners, "USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS")}

      {:kea, "onestatus"} ->
        {:ok, ""}

      {:kea, "onestart"} ->
        send(self(), :start)

        if Process.get(:fail_start) do
          {:error, :unavailable}
        else
          Process.put(:pid, "25")
          {:ok, ""}
        end

      {:kea, "onestop"} ->
        send(self(), :stop)
        Process.delete(:pid)
        {:ok, ""}
    end

    Map.put(sub, :kea, %{
      run: run,
      owner: fn -> {:ok, "25"} end,
      health: fn -> Process.get(:health, :ok) end,
      idle: fn -> true end,
      authorize: fn _ -> {:ok, "trusted"} end
    })
  end

  test "Kea checks the exact independent runtime file with the fixed lease socket and hook",
       %{sub: sub, dhcp: body} do
    sub = kea(sub)
    active = KeaLive.runtime(body)
    assert %{"Dhcp4" => dhcp} = JSON.decode!(active)
    assert dhcp["control-socket"]["socket-name"] == "/var/run/kea/kea4-ctrl-socket"
    assert dhcp["lease-database"]["name"] == "/var/db/kea/gaosense-leases4.csv"

    assert dhcp["hooks-libraries"] == [
             %{"library" => "/usr/local/lib/kea/hooks/libdhcp_lease_cmds.so"}
           ]

    assert dhcp["interfaces-config"]["service-sockets-require-all"]
    assert {:ok, context} = KeaLive.preflight(sub, "", body, @xml)
    assert_received {:parsed, ^active}
    assert :ok = KeaLive.activate(sub, "", body, context)
    assert_received :start
    refute_received :stop
    assert File.read!(Path.join(sub.dir, "active.conf")) == active
    Process.put(:health, {:error, :unavailable})
    assert {:error, :unavailable} = KeaLive.preflight(sub, body, body, @xml)
    assert :ok = KeaLive.rollback(sub, "", body)
    assert_received :stop
    refute File.exists?(Path.join(sub.dir, "active.conf"))
  end

  test "Kea refuses a configured or running DHCP competitor and unrelated files",
       %{sub: sub, dhcp: body} do
    sub = kea(sub)

    for stock <- [
          "<dnsmasq><enable>1</enable></dnsmasq>",
          "<OPNsense><Kea><dhcp4><general><enabled>1</enabled></general></dhcp4></Kea></OPNsense>",
          "<dhcpd><lan><enable/></lan></dhcpd>"
        ] do
      xml = String.replace(@xml, "</opnsense>", stock <> "</opnsense>")
      assert {:error, :denied} = KeaLive.preflight(sub, "", body, xml)
    end

    Process.put(:listeners, "nobody dnsmasq 14 42 udp4 *:67 *:*")
    assert {:error, :denied} = KeaLive.preflight(sub, "", body, @xml)
    Process.delete(:listeners)
    Process.put(:pid, "99")
    assert {:error, :denied} = KeaLive.preflight(sub, "", body, @xml)
    assert {:error, :unconfirmed} = KeaLive.rollback(sub, "", body)
    refute_received :stop
    Process.delete(:pid)
    file = Path.join(sub.dir, "active.conf")
    :ok = PrivateFiles.replace(file, "external")
    assert {:error, :stale_preview} = KeaLive.preflight(sub, "", body, @xml)
    assert {:error, :unconfirmed} = KeaLive.rollback(sub, "", body)
    assert File.read!(file) == "external"
    refute_received :start
  end

  test "a failed Kea replacement can recover the previous service, including a watchdog restart",
       %{sub: sub, dhcp: old} do
    sub = kea(sub)
    assert {:ok, context} = KeaLive.preflight(sub, "", old, @xml)
    assert :ok = KeaLive.activate(sub, "", old, context)
    new = dhcp("7200")
    assert {:ok, context} = KeaLive.preflight(sub, old, new, @xml)
    Process.put(:fail_start, true)
    assert {:error, :unconfirmed} = KeaLive.activate(sub, old, new, context)
    refute Process.get(:pid)
    Process.delete(:fail_start)
    assert :ok = KeaLive.rollback(sub, old, new)
    assert Process.get(:pid) == "25"
    assert File.read!(Path.join(sub.dir, "active.conf")) == KeaLive.runtime(old)
    assert :ok = KeaLive.rollback(sub, old, new)
  end
end
