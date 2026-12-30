defmodule GaoSense.Configd.OperatorTasksTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{
    ActionRegistry,
    Actions,
    Filter,
    Import,
    KeyStage,
    OperatorTasksRegistry,
    PortalTemplate,
    Protocol
  }

  @moduletag :tmp_dir
  @xml """
  <opnsense>
    <system><user><password>private</password></user></system>
    <interfaces>
      <wan><if>em0</if><enable/></wan><lan><if>em1</if><enable/></lan>
      <opt1><if>em2</if></opt1>
    </interfaces>
    <cert><prv>private</prv></cert>
    <OPNsense><Firewall><Filter><rules><rule/></rules></Filter></Firewall></OPNsense>
  </opnsense>
  """

  setup %{tmp_dir: dir} do
    for {name, :local, _, fields} <- OperatorTasksRegistry.definitions() do
      [topic, action] = String.split(name, ".", parts: 2)
      opts = Enum.map_join(fields, "\n", fn {k, v} -> "#{k}:#{v}" end)
      File.write!(Path.join(dir, "actions_#{topic}.conf"), "[#{action}]\n#{opts}\n", [:append])
    end

    {:ok, defs} = Import.inventory(dir)
    %{defs: defs, vault: %{dir: Path.join(dir, "keys"), uid: File.stat!(dir).uid}}
  end

  test "only exact definitions qualify, and no socket or generic read can generate material", %{
    defs: defs,
    tmp_dir: dir
  } do
    path = Path.join(dir, "compatibility.json")
    assert {:ok, _} = Import.publish(@xml, dir, path)
    assert map_size(defs) == 11
    no_read = fn _ -> flunk("unexpected probe") end

    for {name, row} <- defs do
      assert Actions.mode(name, row) == :local
      assert Actions.mode(name, %{row | source: "actions_other.conf"}) == :catalog

      assert [1, "error", "local_only"] =
               Protocol.handle(JSON.encode!([1, "compat.invoke", name, []]), path)
               |> JSON.decode!()

      for k <- ~w(type command parameters allowed_groups errors) do
        changed = %{row | options: Map.put(row.options, k, "other")}
        assert Actions.mode(name, changed) == :catalog
        assert {:error, :denied} = Filter.invoke(name, [], Map.put(defs, name, changed), no_read)
      end

      if ActionRegistry.local_scope(name) in [:keygen, :transform] do
        assert {:error, :denied} = Filter.invoke(name, [], defs, no_read)
      else
        assert {:error, :invalid_parameters} = Filter.invoke(name, ["--all"], defs, no_read)
      end
    end
  end

  test "power previews count enabled devices and reset scope without exposing secrets", %{
    defs: defs
  } do
    read = fn
      :xml -> @xml
      :devices -> %{"em0" => ["192.0.2.1"], "em2" => []}
    end

    for {name, target} <- [
          {"system.reboot", :reboot},
          {"system.halt", :poweroff},
          {"firmware.reboot", :reboot},
          {"firmware.poweroff", :poweroff},
          {"system.reset_factory_defaults", :factory_reset}
        ] do
      assert {:ok,
              %{
                preview: true,
                target: ^target,
                assigned: 3,
                enabled: 2,
                enabled_missing_device: 1,
                enabled_with_addresses: 1
              } = result} =
               Filter.invoke(name, [], defs, read)

      refute JSON.encode!(result) =~ "private"

      if target == :factory_reset,
        do: assert(%{accounts: 1, certificates: 1, rules: 1} = result.configured)
    end
  end

  test "state impact uses exact labels and IPv6 gateways with a single read", %{defs: defs} do
    data = """
    all tcp 192.0.2.7:1234 -> 198.51.100.10:443 ESTABLISHED:ESTABLISHED
       age 00:00:30, expires in 00:01:00, 1:2 pkts, 20:30 bytes, rule 1, rlabel private
       id: 123456789abcdef0 creatorid: abcdef12 route-to: 2001:db8::1
    all udp 192.0.2.8:1234 -> 198.51.100.10:53 SINGLE:MULTIPLE
       age 00:00:10, expires in 00:00:50, 1:1 pkts, 10:20 bytes, rule 2, rlabel private2
       id: 123456789abcdef1 creatorid: abcdef12 gateway: 192.0.2.1
    """

    read = fn ["-vv", "-s", "states"] -> data end

    for {name, arg} <- [
          {"filter.kill.states", "private"},
          {"filter.kill.gateway_states", "2001:db8:0::1"}
        ] do
      assert {:ok,
              %{
                preview: true,
                scanned: 2,
                affected: 1,
                bytes: 50,
                packets: 3,
                protocols: %{"tcp" => 1}
              } = result} =
               Filter.invoke(name, [arg], defs, read)

      refute JSON.encode!(result) =~ ~r/private|192\.0|abcdef|db8/
      assert {:error, :invalid_parameters} = Filter.invoke(name, [], defs, read)

      assert {:error, :invalid_response} =
               Filter.invoke(name, [arg], defs, fn _ -> String.replace(data, "id:", "-") end)
    end

    assert {:ok, %{affected: 0}} = Filter.invoke("filter.kill.states", ["absent"], defs, read)
  end

  test "keys are bounded, staged in private new files and absent from all return values", %{
    vault: vault
  } do
    fixture = Base.encode64(:binary.copy("a", 32))

    static =
      "-----BEGIN OpenVPN Static key V1-----\n" <>
        String.duplicate(String.duplicate("a", 32) <> "\n", 16) <>
        "-----END OpenVPN Static key V1-----"

    run = fn
      "/usr/bin/wg", [verb] when verb in ~w(genpsk genkey) -> {fixture <> "\n", 0}
      "/usr/local/sbin/openvpn", ["--genkey", "tls-crypt"] -> {"# header\n" <> static <> "\n", 0}
    end

    for {name, args, key, expected} <- [
          {"wireguard.gen_keypair", [], "privkey", fixture},
          {"wireguard.gen_psk", [], "psk", fixture},
          {"openvpn.genkey", ["tls-crypt"], "key", static}
        ] do
      assert {:ok, %{staged: true, file: file} = result} = KeyStage.stage(name, args, vault, run)
      assert map_size(result) == 2
      refute JSON.encode!(result) =~ fixture
      path = Path.join(vault.dir, file)
      assert Bitwise.band(File.stat!(path).mode, 0o7777) == 0o600
      body = File.read!(path) |> JSON.decode!()
      assert body[key] == expected
      if key == "privkey", do: assert(byte_size(Base.decode64!(body["pubkey"])) == 32)
    end

    assert Bitwise.band(File.stat!(vault.dir).mode, 0o7777) == 0o700
    for _ <- 4..8, do: assert({:ok, _} = KeyStage.stage("wireguard.gen_psk", [], vault, run))
    assert {:error, :storage} = KeyStage.stage("wireguard.gen_psk", [], vault, run)
    assert length(File.ls!(vault.dir)) == 8
  end

  test "denies user secrets, malformed generators, failed commands and unsafe storage", %{
    vault: vault
  } do
    no_run = fn _, _ -> flunk("unexpected generator") end

    for args <- [[], ["tls-crypt-v2-client"], ["secret", "private"], ["--help"]] do
      assert {:error, :invalid_parameters} = KeyStage.stage("openvpn.genkey", args, vault, no_run)
    end

    for output <- [{"private", 0}, {"private", 1}, {"", 0}] do
      assert {:error, :unavailable} =
               KeyStage.stage("wireguard.gen_keypair", [], vault, fn _, _ -> output end)
    end

    assert [] = File.ls!(vault.dir)
    File.chmod!(vault.dir, 0o755)
    assert {:error, :storage} = KeyStage.stage("wireguard.gen_psk", [], vault, no_run)
  end

  defp archive(files) do
    {:ok, {_, zip}} = :zip.create(~c"input.zip", files, [:memory])
    Base.encode64(zip)
  end

  test "strip an outer folder, excluded assets, unmodified assets and OS metadata in memory" do
    data = String.duplicate("new", 24_000)

    input =
      archive([
        {~c"www/index.html", data},
        {~c"www/js/a.js", "stock"},
        {~c"www/css/base.css", "overridden"},
        {~c"__MACOSX/a", "ignored"}
      ])

    read = fn
      "exclude.list" -> "css/base.css\n"
      "index.html" -> "default"
      "js/a.js" -> "stock"
    end

    assert {:ok, %{payload: payload, size: size}} = PortalTemplate.strip(input, read)
    assert byte_size(payload) == size
    assert {:ok, [{~c"index.html", ^data}]} = :zip.extract(Base.decode64!(payload), [:memory])

    direct = archive([{~c"index.html", "changed"}, {~c"css/base.css", "overridden"}])
    assert {:ok, %{payload: repacked}} = PortalTemplate.strip(direct, read)

    assert {:ok, [{~c"index.html", "changed"}]} =
             :zip.extract(Base.decode64!(repacked), [:memory])
  end

  test "malformed, oversized, ambiguous and escaping archives fail before an asset read" do
    no_read = fn _ -> send(self(), :unexpected_read) end
    # OTP rewrites absolute names at creation, so mutate both headers.
    absolute =
      archive([{~c"index.html", "a"}, {~c"aabsolute", "b"}])
      |> Base.decode64!()
      |> :binary.replace("aabsolute", "/absolute", [:global])
      |> Base.encode64()

    assert {:error, :invalid_parameters} = PortalTemplate.convert(["/some/path"])

    for body <- [
          "random",
          Base.encode64("not a ZIP"),
          archive([{~c"index.html", "a"}, {~c"../file", "b"}]),
          archive([{~c"www/index.html", "a"}, {~c"other/index.html", "b"}]),
          archive([{~c"index.html", "a"}, {~c"INDEX.html", "b"}]),
          absolute
        ] do
      assert {:error, :invalid_parameters} = PortalTemplate.strip(body, no_read)
    end

    big = archive([{~c"index.html", :binary.copy("a", 2_097_153)}])
    assert {:error, :too_large} = PortalTemplate.strip(big, no_read)
    # Falsified lengths in local and central headers cannot bypass the
    # inflation bound.
    fake =
      Base.decode64!(big)
      |> :binary.replace(<<2_097_153::little-32>>, <<8::little-32>>, [:global])

    assert {:error, :too_large} = PortalTemplate.strip(Base.encode64(fake), no_read)
    refute_received :unexpected_read
  end
end
