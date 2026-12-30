defmodule GaoSense.Configd.IPv6LiveTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.{IPv6Live, PrivateFiles, ProfileDeploy, ProfileStore}

  @moduletag :tmp_dir
  @xml """
  <opnsense><interfaces>
    <lan><enable/><if>vtnet6</if><ipaddrv6>2001:db8:6::1</ipaddrv6><subnetv6>64</subnetv6></lan>
  </interfaces></opnsense>
  """
  @interfaces """
  vtnet6: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
  \tether 52:54:00:12:00:07
  \tinet 198.18.0.1/24 broadcast 198.18.0.255
  \tinet6 fe80::123%vtnet6 prefixlen 64 scopeid 0x7
  \tinet6 2001:db8:6::1 prefixlen 64
  """
  @kea %{
    "interface" => "lan",
    "lease" => "3600",
    "dhcp6" => [
      %{"start" => "2001:db8:6::100", "end" => "2001:db8:6::1ff", "dns" => "2001:db8:6::53"}
    ],
    "delegation" => [%{"prefix" => "2001:db8:7::", "length" => "56", "size" => "64"}]
  }
  @ra %{"interface" => "lan", "mode" => "managed", "dns6" => "2001:db8:6::53"}
  @profiles [
    {"kea6", @kea, %{@kea | "lease" => "7200"}},
    {"radvd", @ra, %{@ra | "mode" => "slaac"}}
  ]

  defp run(:dhcp6_interfaces), do: {:ok, Process.get(:interfaces, @interfaces)}
  defp run(:ipv6_forwarding), do: {:ok, Process.get(:forwarding, "1")}
  defp run(:kea6_process), do: {:ok, Process.get("kea6", "")}
  defp run(:radvd_process), do: {:ok, Process.get("radvd", "")}

  defp run({:radvd_child, "82"}), do: {:ok, Process.get(:child, "")}

  defp run(:dhcp6_listeners) do
    pid = Process.get(:listener, Process.get("kea6", ""))
    row = if pid == "", do: "", else: "root kea-dhcp6 #{pid} 8 udp6 *:547 *:*\n"
    {:ok, "USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS\n" <> row}
  end

  defp run({:ipv6, name, "onestatus"}), do: {:ok, Process.get(name)}

  defp run({:ipv6, name, "onestart"}) do
    send(self(), {:start, name})

    if Process.delete(:fail_start) || Process.delete({:fail_start, name}) do
      {:error, :unavailable}
    else
      Process.put(name, "82")
      {:ok, "started"}
    end
  end

  defp run({:ipv6, name, "onestop"}) do
    send(self(), {:stop, name})
    Process.delete(name)
    {:ok, "stopped"}
  end

  setup %{tmp_dir: temp} do
    uid = File.stat!(temp).uid

    store = %{
      dir: Path.join(temp, "profiles"),
      uid: uid,
      read: fn -> {:ok, Process.get(:xml, @xml)} end,
      check: fn _, _ -> :ok end,
      live: %{},
      ipv6: %{
        run: &run/1,
        authorize: fn _, _ -> {:ok, "binary"} end,
        idle: fn _ -> not Process.get(:stale, false) end,
        owner: fn _ -> {:ok, "82"} end,
        health: fn _, _ -> Process.get(:health, :ok) end,
        wait: fn callback, _ -> callback.() end
      }
    }

    %{store: store}
  end

  defp req(store, args), do: ProfileStore.request(store, args, nil, :local)

  defp save(store, name, data) do
    json = JSON.encode!(data)
    assert {:ok, %{sha256: sha}} = req(store, ["profile_plan", name, json])
    assert {:ok, _} = req(store, ["profile_publish", name, sha, json])
    PrivateFiles.replace(Path.join([store.dir, name, "enable-live"]), name <> "-v1\n")
  end

  defp plan(store, name) do
    assert {:ok, %{sha256: sha}} = req(store, ["profile_preview", name])
    ["profile_deploy", name, sha]
  end

  test "the whole committed Kea6 aggregate remains reserved across private draft changes", %{
    store: store
  } do
    check = &ProfileDeploy.available_prefix?(store, @xml, &1)
    assert check.("2001:db8:7:ff::1")
    :ok = save(store, "kea6", @kea)
    assert check.("2001:db8:7:ff::1")
    assert {:ok, _} = req(store, plan(store, "kea6"))
    refute check.("2001:db8:7::1")
    refute check.("2001:db8:7:ff::1")
    assert check.("2001:db8:7:100::1")
    :ok = save(store, "kea6", %{@kea | "delegation" => []})
    refute check.("2001:db8:7:ff::1")
    assert {:ok, _} = req(store, plan(store, "kea6"))
    assert check.("2001:db8:7:ff::1")
    File.write!(Path.join([store.dir, "kea6", "active.conf"]), "external change")
    refute check.("2001:db8:7:100::1")
  end

  test "Kea6 rechecks both sides of WAN renumbering and rejects an ambiguous journal", %{
    store: store,
    tmp_dir: temp
  } do
    dir = Path.join(temp, "watchdog")
    :ok = PrivateFiles.directory(%{dir: dir, uid: store.uid})
    path = Path.join(dir, "wan.json")
    store = Map.put(store, :wan_journal, path)

    row = %{
      "dev" => "em1",
      "mac" => "02:00:00:00:00:01",
      "address" => "2001:db8:9::1",
      "expires" => 120,
      "preferred" => 60
    }

    conflict = %{row | "address" => "2001:db8:7:ff::1"}
    :ok = save(store, "kea6", @kea)
    deploy = plan(store, "kea6")

    for entries <- [[row, conflict], [conflict, row], [conflict], [%{"invalid" => true}]] do
      :ok = PrivateFiles.replace(path, JSON.encode!([1, entries]))
      assert {:error, _} = req(store, deploy)
    end

    refute_received {:start, _}
    :ok = PrivateFiles.replace(path, JSON.encode!([1, [row]]))
    assert {:ok, _} = req(store, deploy)
    assert {:ok, _} = IPv6Live.committed(store, "kea6", :running)
    :ok = PrivateFiles.replace(path, JSON.encode!([1, [conflict]]))
    assert {:error, _} = IPv6Live.committed(store, "kea6", :running)
    File.rm!(path)
    assert {:ok, _} = IPv6Live.committed(store, "kea6", :running)
  end

  test "the RA profile checks the configure contract alongside each service action" do
    alias GaoSense.Configd.{Actions, LiveCommand}

    for verb <- ~w(start restart) do
      name = "radvd." <> verb

      conf = """
      [#{verb}]
      command:/usr/local/sbin/pluginctl -s radvd #{verb}
      type:script
      [configure]
      command:/usr/local/sbin/pluginctl -c radvd
      type:script
      """

      assert {:ok, defs} = Actions.parse("actions_radvd.conf", conf)
      assert LiveCommand.authorized?(name, defs)
      refute LiveCommand.authorized?(name, Map.delete(defs, "radvd.configure"))
      refute LiveCommand.authorized?(name, Map.delete(defs, name))

      refute LiveCommand.authorized?(
               name,
               put_in(defs["radvd.configure"].options["command"], "other")
             )
    end
  end

  test "the joint service path starts Kea6 before RA and restores both failed upgrades", %{
    store: store
  } do
    names = ~w(kea6 radvd)
    for {name, data, _} <- @profiles, do: :ok = save(store, name, data)

    preview = fn ->
      assert {:ok, %{profiles: profiles, sha256: sha}} = req(store, ["batch_preview" | names])
      assert Enum.map(profiles, & &1.service) == names
      ["batch_deploy" | names] ++ [sha]
    end

    assert {:ok, %{status: "running", services: ^names}} = req(store, preview.())
    assert_received {:start, first}
    assert first == "kea6"
    assert_received {:start, "radvd"}

    for {name, _, second} <- @profiles do
      update = if name == "radvd", do: %{@ra | "mode" => "assisted"}, else: second
      :ok = save(store, name, update)
    end

    paths = for name <- names, do: Path.join([store.dir, name, "active.conf"])
    previous = Enum.map(paths, &File.read!/1)
    Process.put({:fail_start, "radvd"}, true)
    assert {:error, :rolled_back} = req(store, preview.())
    assert Enum.map(paths, &File.read!/1) == previous
    assert Enum.all?(names, &(Process.get(&1) == "82"))
    refute ProfileDeploy.pending?(store)
  end

  test "joint mode, resolver and order are checked before opening a transaction", %{store: store} do
    :ok = save(store, "kea6", @kea)

    for ra <- [%{@ra | "mode" => "slaac"}, %{@ra | "dns6" => "2001:db8:6::54"}] do
      :ok = save(store, "radvd", ra)
      assert {:error, :invalid_parameters} = req(store, ~w(batch_preview kea6 radvd))
    end

    :ok = save(store, "radvd", @ra)
    assert {:error, :invalid_parameters} = req(store, ~w(batch_preview radvd kea6))
    assert {:ok, %{sha256: sha}} = req(store, ~w(batch_preview kea6 radvd))
    assert {:error, :stale_preview} = req(store, ["profile_deploy", "kea6", sha])
    File.rm!(Path.join([store.dir, "radvd", "enable-live"]))
    assert {:error, :denied} = req(store, ["batch_deploy", "kea6", "radvd", sha])
    refute_received {:start, _}
    refute ProfileDeploy.pending?(store)
  end

  test "independent deployment, restart compensation and persistent committed source", %{
    store: store
  } do
    for {name, first, second} <- @profiles do
      :ok = save(store, name, first)
      request = plan(store, name)
      assert {:ok, %{status: "running", service: ^name}} = req(store, request)
      assert_received {:start, ^name}
      dir = Path.join(store.dir, name)
      original = File.read!(Path.join(dir, "current.conf"))
      runtime = IPv6Live.runtime(name, original)
      assert File.read!(Path.join(dir, "active.conf")) == runtime
      assert {name, :ok} in ProfileDeploy.observed(store)

      if name == "kea6" do
        %{"Dhcp6" => dhcp} = JSON.decode!(runtime)
        assert dhcp["control-socket"]["socket-name"] == "/var/run/kea/kea6-ctrl-socket"
        assert dhcp["lease-database"]["name"] == "/var/db/kea/gaosense-leases6.csv"

        assert hd(dhcp["subnet6"])["pd-pools"] == [
                 %{"prefix" => "2001:db8:7::", "prefix-len" => 56, "delegated-len" => 64}
               ]
      end

      :ok = save(store, name, second)
      request = plan(store, name)
      Process.put(:fail_start, true)
      assert {:error, :rolled_back} = req(store, request)
      assert_received {:stop, ^name}
      assert_received {:start, ^name}
      assert_received {:start, ^name}
      assert File.read!(Path.join(dir, "active.conf")) == runtime
      assert Process.get(name) == "82"
      refute ProfileDeploy.pending?(store)
      assert {:ok, _} = req(store, request)
      assert File.read!(Path.join(dir, "active.conf")) != runtime
    end

    refute ProfileDeploy.compatible_dhcp?(store, String.replace(@xml, "vtnet6", "vtnet7"))
  end

  test "foreign or ambiguous daemons, listeners and changed bindings block before any stop", %{
    store: store
  } do
    for {name, data, _} <- @profiles do
      :ok = save(store, name, data)
      request = plan(store, name)

      for {key, value} <- [
            {name, "17"},
            {name, "82\n17"},
            {:stale, true},
            {:interfaces, String.replace(@interfaces, "2001:db8:6::1", "2001:db8:6::2")},
            {:interfaces,
             String.replace(@interfaces, "6::1 prefixlen 64", "6::1 prefixlen 64 tentative")},
            {:interfaces, String.replace(@interfaces, "fe80::", "fd00::")},
            {:interfaces, String.replace(@interfaces, "52:54:00", "02:02:02")},
            {:xml,
             String.replace(
               @xml,
               "</opnsense>",
               "<dnsmasq><enable>1</enable></dnsmasq></opnsense>"
             )},
            if(name == "kea6", do: {:listener, "17"}, else: {:forwarding, "0"})
          ] do
        Process.put(key, value)
        assert {:error, _} = req(store, request)
        Process.delete(key)
      end
    end

    refute_received {:stop, _}
    refute_received {:start, _}
  end

  test "failed health checks compensate a first install and leave no socket owner", %{
    store: store
  } do
    for {name, data, _} <- @profiles do
      :ok = save(store, name, data)
      Process.put(:health, {:error, :unavailable})
      assert {:error, :rolled_back} = req(store, plan(store, name))
      assert_received {:start, ^name}
      assert_received {:stop, ^name}
      refute File.exists?(Path.join([store.dir, name, "active.conf"]))
      refute ProfileDeploy.pending?(store)
    end
  end

  test "startup retains the undo journal on unknown ownership and safely retries", %{store: store} do
    for {name, data, _} <- @profiles do
      :ok = save(store, name, data)
      dir = Path.join(store.dir, name)
      new = File.read!(Path.join(dir, "current.conf"))
      path = Path.join(dir, "active.conf")
      runtime = IPv6Live.runtime(name, new)

      :ok =
        PrivateFiles.replace(
          Path.join(store.dir, "transaction.json"),
          JSON.encode!([%{name: name, old: "", new: new}])
        )

      :ok = PrivateFiles.replace(path, runtime)
      Process.put(name, "17")
      assert {:error, :unconfirmed} = ProfileDeploy.recover(store, nil)
      assert ProfileDeploy.pending?(store)
      refute_received {:stop, ^name}
      Process.put(name, "82")
      :ok = PrivateFiles.replace(path, "foreign")
      assert {:error, :unconfirmed} = ProfileDeploy.recover(store, nil)
      refute_received {:stop, ^name}
      :ok = PrivateFiles.replace(path, runtime)
      assert :ok = ProfileDeploy.recover(store, nil)
      assert_received {:stop, ^name}
      refute ProfileDeploy.pending?(store)
      refute File.exists?(path)
    end
  end

  test "boot and live lease reads require the same committed, healthy and reproducible service",
       %{store: store} do
    for {name, first, second} <- @profiles do
      :ok = save(store, name, first)
      assert {:ok, _} = req(store, plan(store, name))
      dir = Path.join(store.dir, name)
      active = File.read!(Path.join(dir, "current.conf"))
      [source] = Path.wildcard(Path.join(dir, "source-*.json"))
      :ok = save(store, name, second)
      File.rm!(Path.join(dir, "enable-live"))
      check = &IPv6Live.committed(store, name, &1)
      assert {:ok, ^active} = check.(:running)
      assert {:error, _} = check.(:stopped)
      Process.put(:health, {:error, :unavailable})
      assert {:error, _} = check.(:running)
      Process.delete(:health)
      Process.delete(name)
      assert {:ok, ^active} = check.(:stopped)
      assert {:error, _} = check.(:running)

      pending = Path.join(store.dir, "transaction.json")
      :ok = PrivateFiles.replace(pending, "[]")
      assert {:error, _} = check.(:stopped)
      File.rm!(pending)
      path = Path.join(dir, "active.conf")
      :ok = PrivateFiles.replace(path, "unknown")
      assert {:error, _} = check.(:stopped)
      :ok = PrivateFiles.replace(path, IPv6Live.runtime(name, active))
      assert {:ok, ^active} = check.(:stopped)
      File.rm!(source)
      assert {:error, _} = check.(:stopped)
      Process.put(name, "82")
      :ok = PrivateFiles.replace(Path.join(dir, "enable-live"), name <> "-v1\n")
      assert {:error, _} = req(store, ["profile_preview", name])
      refute_received {:stop, ^name}
    end
  end

  test "publication history pruning retains the active profile's source", %{store: store} do
    :ok = save(store, "kea6", @kea)
    assert {:ok, _} = req(store, plan(store, "kea6"))

    for seconds <- 3601..3618 do
      :ok = save(store, "kea6", %{@kea | "lease" => Integer.to_string(seconds)})
    end

    assert {:ok, %{revisions: revisions}} = req(store, ~w(profile_history kea6))
    assert length(revisions) == 16
    assert ProfileDeploy.compatible_dhcp?(store, @xml)
  end

  test "radvd accepts its own privilege separation child and refuses another master", %{
    store: store
  } do
    :ok = save(store, "radvd", @ra)
    assert {:ok, _} = req(store, plan(store, "radvd"))
    Process.put("radvd", "99\n82")
    assert {:error, _} = IPv6Live.committed(store, "radvd", :running)
    Process.put(:child, "99")
    assert {:ok, _} = IPv6Live.committed(store, "radvd", :running)
    Process.put("radvd", "99\n82\n100")
    assert {:error, _} = IPv6Live.committed(store, "radvd", :running)
  end

  test "one boot-local recovery grant starts only the committed service once", %{
    store: store,
    tmp_dir: tmp
  } do
    dir = Path.join(tmp, "run")
    :ok = PrivateFiles.directory(%{dir: dir, uid: store.uid})
    audit = %{dir: Path.join(tmp, "audit"), uid: store.uid}

    for {name, first, second} <- @profiles do
      :ok = save(store, name, first)
      assert {:ok, _} = req(store, plan(store, name))
      assert_received {:start, ^name}
      :ok = save(store, name, second)
      grant = Path.join(dir, "recover-" <> name)
      bytes = File.read!(Path.join([store.dir, name, "active.conf"]))
      sha = GaoSense.Configd.PFPreviewCLI.digest(bytes) <> "\n"
      check = fn -> IPv6Live.recover_once(store, name, dir, audit) end
      :ok = PrivateFiles.replace(grant, sha)
      assert :skip = check.()
      Process.put(name, "55")
      assert :skip = check.()
      assert {name, :unknown} in ProfileDeploy.observed(store)
      Process.delete(name)
      assert {name, :drift} in ProfileDeploy.observed(store)
      Process.put(:stale, true)
      assert :skip = check.()
      Process.delete(:stale)
      :ok = PrivateFiles.replace(grant, String.duplicate("0", 64) <> "\n")
      assert :skip = check.()
      :ok = PrivateFiles.replace(grant, sha)
      :ok = File.chmod(grant, 0o644)
      assert :skip = check.()
      :ok = File.chmod(grant, 0o600)
      pending = Path.join(store.dir, "transaction.json")
      :ok = PrivateFiles.replace(pending, "[]")
      assert :skip = check.()
      File.rm!(pending)
      refute_received {:start, ^name}
      assert {:ok, :recovered} = check.()
      assert_received {:start, ^name}
      refute File.exists?(grant)
      assert {name, :ok} in ProfileDeploy.observed(store)
      assert File.read!(Path.join([store.dir, name, "active.conf"])) == bytes
      Process.delete(name)
      assert :skip = check.()
      :ok = PrivateFiles.replace(grant, sha)
      Process.put(:fail_start, true)
      assert {:error, :unconfirmed} = check.()
      assert_received {:start, ^name}
      assert :skip = check.()
      refute_received {:start, ^name}
      refute_received {:stop, ^name}
    end
  end
end
