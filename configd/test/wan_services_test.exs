defmodule GaoSense.Configd.WanServicesTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{IPv6Live, LiveCommand, PrivateFiles, WanServices, WanServicePlan}

  @moduletag :tmp_dir

  @defs """
  [configure.dns]
  command:/usr/local/sbin/pluginctl -c dns
  parameters:
  type:script

  [configure.dhcp]
  command:/usr/local/sbin/pluginctl -c dhcp
  parameters:
  type:script
  """

  defp rows(generation) do
    for i <- 1..2 do
      %{
        "dev" => "em#{i}",
        "mac" => "02:00:00:00:00:0#{i}",
        "address" => "2001:db8:#{generation}:#{i}::1",
        "preferred" => 1150,
        "expires" => 1200
      }
    end
  end

  defp run(:wan_interfaces) do
    now = Process.get(:now, 1000)
    renewal = Process.get(:extension, 0)

    lifetime =
      Process.get(:observed, "pltime #{1150 + renewal - now} vltime #{1200 + renewal - now}")

    data =
      Enum.map_join(1..2, fn i ->
        """
        em#{i}: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
        \tether 02:00:00:00:00:0#{i}
        \tinet6 fe80::1%em#{i} prefixlen 64 scopeid 0x#{i}
        \tinet6 2001:db8:1:#{i}::1 prefixlen 64 #{lifetime}
        \tinet6 2001:db8:2:#{i}::1 prefixlen 64 pltime #{1150 - now} vltime #{1200 - now}
        """
      end)

    {:ok, data}
  end

  defp run(:ipv6_forwarding), do: {:ok, "1"}
  defp run(:kea6_process), do: {:ok, Process.get("kea6", "")}
  defp run(:radvd_process), do: {:ok, Process.get("radvd", "")}

  defp run(:dhcp6_listeners) do
    row = if Process.get("kea6"), do: "root kea-dhcp6 82 8 udp6 *:547 *:*", else: ""
    {:ok, "USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS\n" <> row}
  end

  defp run({:ipv6, name, "onestatus"}), do: {:ok, Process.get(name)}

  defp run({:ipv6, name, "onestop"}) do
    event({:stop, name})
    Process.delete(name)
    {:ok, "stopped"}
  end

  defp run({:wan_child, name, "81"}), do: {:ok, Process.get(name, "")}

  defp run({:wan_ipv6, name, deadline}) do
    assert deadline > Process.get(:now, 1000)
    Process.put(:deadline, deadline)
    event({:start, name})
    Process.put(name, "82")
    if Process.delete({:fail, name}), do: {:error, :unavailable}, else: {:ok, "started"}
  end

  defp run({:unbound, "context"}), do: {:ok, "configured"}

  defp run({:unbound, "hosts"}) do
    {:ok,
     Enum.map_join(Process.get(:records, %{}), "\n", fn {name, ip} ->
       "#{name} 20 IN AAAA #{ip}"
     end) <> Process.get(:extra, "")}
  end

  defp run({:wan_dns, name, ip}) do
    event({:dns, name, ip})
    records = Process.get(:records, %{})
    Process.put(:records, if(ip, do: Map.put(records, name, ip), else: Map.delete(records, name)))
    if Process.delete(:lost), do: {:error, :unavailable}, else: {:ok, "ok"}
  end

  defp event(val), do: Process.put(:events, [val | Process.get(:events, [])])
  defp events, do: Enum.reverse(Process.delete(:events) || [])
  defp journal(s), do: Path.join(Path.dirname(s.file), "wan-services.json")
  defp file(s, name), do: Path.join([Path.dirname(s.file), "wan-services", name, "active.conf"])

  setup %{tmp_dir: dir} do
    uid = File.stat!(dir).uid
    file = Path.join([dir, "run", "wan.json"])
    defs = Path.join(dir, "actions_plugins.conf")
    File.write!(defs, @defs)

    profiles = %{
      dir: Path.join(dir, "profiles"),
      uid: uid,
      live: %{},
      wan_journal: file,
      read: fn -> {:ok, "<opnsense><interfaces/></opnsense>"} end,
      check: fn name, path ->
        assert File.read!(path) != ""
        if Process.get(:invalid) == name, do: {:error, :invalid}, else: :ok
      end,
      wan_dns: %{
        run: &run/1,
        authorize: fn -> :ok end,
        query: fn name, ip -> Process.get(:records)[name] == ip and !Process.get(:offline) end
      },
      ipv6: %{
        run: &run/1,
        authorize: fn _, _ -> {:ok, "ok"} end,
        idle: fn _ -> true end,
        owner: fn _ -> {:ok, "81"} end,
        health: fn _, _ -> :ok end,
        wait: fn fun, _ -> fun.() end
      }
    }

    :ok = PrivateFiles.directory(profiles)

    for name <- ~w(unbound kea6 radvd) do
      path = Path.join(profiles.dir, name)
      :ok = PrivateFiles.directory(%{dir: path, uid: uid})
      :ok = PrivateFiles.replace(Path.join(path, "enable-live"), name <> "-v1\n")
    end

    s = %{
      file: file,
      uid: uid,
      profiles: profiles,
      audit: nil,
      directory: dir,
      current?: fn -> !Process.get(:revoked) end,
      clock: fn -> Process.get(:now, 1000) end,
      services_enabled: true
    }

    %{s: s, defs: defs}
  end

  test "two LANs publish DNS before stateless Kea and RA, then drain in reverse", %{s: s} do
    assert :ok = WanServices.sync(s, rows(1), [])
    assert [{:dns, _, _}, {:dns, _, _}, {:start, "kea6"}, {:start, "radvd"}] = events()

    assert %{"Dhcp6" => %{"subnet6" => [first, second]}} =
             JSON.decode!(File.read!(file(s, "kea6")))

    assert first["subnet"] == "2001:db8:1:1::/64"
    refute Map.has_key?(first, "pools")
    assert second["option-data"] == [%{"name" => "dns-servers", "data" => "2001:db8:1:2::1"}]
    assert File.read!(file(s, "radvd")) =~ "AdvValidLifetime 180;"
    assert :ok = WanServices.sync(s, rows(1), [])
    assert [] == events()
    Process.put(:records, %{})
    assert :ok = WanServices.sync(s, rows(1), [])
    assert [{:dns, _, _}, {:dns, _, _}] = events()
    assert :ok = WanServices.sync(s, [], [])
    assert [{:stop, "radvd"}, {:stop, "kea6"}, {:dns, _, nil}, {:dns, _, nil}] = events()
    assert :ok = WanServices.sync(s, [], [])
    refute File.exists?(journal(s))
  end

  test "a renewed identical RA configuration resets its countdown only on a fresh lease", %{s: s} do
    assert :ok = WanServices.sync(s, rows(1), [])
    events()
    Process.put(:now, 1050)
    Process.put(:extension, 50)
    renewed = for r <- rows(1), do: %{r | "preferred" => 1200, "expires" => 1250}
    assert :ok = WanServices.sync(s, renewed, [])
    assert [{:stop, "kea6"}, {:start, "kea6"}, {:stop, "radvd"}, {:start, "radvd"}] = events()
    assert Process.get(:deadline) == 1190
    Process.put(:now, 1070)
    retired = for r <- renewed, do: %{r | "preferred" => 1070, "expires" => 1130}
    assert :ok = WanServices.sync(s, rows(2), retired)
    text = File.read!(file(s, "radvd"))
    assert text =~ "prefix 2001:db8:1:2::/64"
    assert text =~ "AdvPreferredLifetime 0;"
    assert text =~ "AdvValidLifetime 20;"
    assert text =~ "DecrementLifetimes off;"
    assert Process.get(:deadline) == 1108
    assert text =~ "DecrementLifetimes on;"
    refute File.read!(file(s, "kea6")) =~ "2001:db8:1:"
    assert Process.get(:records)["gw-em2.pd.home.arpa."] == "2001:db8:2:2::1"
    Process.put(:now, 1090)
    assert :ok = WanServices.sync(s, rows(2), retired)
    assert File.read!(file(s, "radvd")) =~ "AdvValidLifetime 0;"
    assert Process.get(:deadline) == 1140
  end

  test "a lost final acknowledgement restores only the remaining previous lifetime", %{s: s} do
    assert :ok = WanServices.sync(s, rows(1), [])
    Process.put(:now, 1030)
    Process.put({:fail, "radvd"}, true)
    assert {:error, :wan_conflict} = WanServices.sync(s, rows(2), [])
    assert File.read!(file(s, "radvd")) =~ "AdvValidLifetime 150;"
    assert File.read!(file(s, "kea6")) =~ "2001:db8:1:"
    assert Process.get(:records)["gw-em1.pd.home.arpa."] == "2001:db8:1:1::1"
    assert :ok = WanServices.sync(s, rows(1), [])
    Process.put(:now, 1130)
    assert :ok = WanServices.expire(s)
    refute File.exists?(journal(s))
    assert Process.get(:records) == %{}
  end

  test "a DNS error aborts before Kea and lost acknowledgements leave no records", %{s: s} do
    for key <- [:offline, :lost] do
      Process.put(key, true)
      assert {:error, _} = WanServices.sync(s, rows(1), [])
      assert Process.get(:records) == %{}
      refute Enum.any?(events(), &match?({:start, _}, &1))
      Process.delete(key)
    end
  end

  test "recovery drains ambiguous generations, preserving unrelated records and bytes", %{s: s} do
    assert :ok = WanServices.sync(s, rows(1), [])
    [1, old, nil] = JSON.decode!(File.read!(journal(s)))
    pending = [1001, rows(2), []]
    :ok = PrivateFiles.replace(journal(s), JSON.encode!([1, old, pending]))
    plan = WanServicePlan.render(pending)
    :ok = PrivateFiles.replace(file(s, "kea6"), plan["kea6"])
    Process.put(:extra, "\ngw-em1.pd.home.arpa. 60 IN A 192.0.2.2")
    assert {:error, :recovery_required} = WanServices.expire(s)
    assert File.exists?(journal(s))
    assert Map.keys(Process.get(:records)) == ["gw-em1.pd.home.arpa."]
    refute File.exists?(file(s, "kea6"))
    Process.delete(:extra)
    :ok = PrivateFiles.replace(file(s, "radvd"), "foreign")
    assert {:error, :recovery_required} = WanServices.expire(s)
    assert "foreign" == File.read!(file(s, "radvd"))
    File.rm!(file(s, "radvd"))
    assert :ok = WanServices.expire(s)
    refute Process.get("radvd")
    refute Process.get("kea6")
    refute File.exists?(journal(s))
  end

  test "both plugin contracts, independent grants, ownership and parser checks are mandatory", %{
    s: s,
    defs: defs
  } do
    for action <- ["-c dns", "-c dhcp"] do
      File.write!(defs, String.replace(@defs, action, "-c other"))
      assert {:error, _} = WanServices.sync(s, rows(1), [])
    end

    File.write!(defs, @defs)
    Process.put(:invalid, "radvd")
    assert {:error, _} = WanServices.sync(s, rows(1), [])
    Process.delete(:invalid)
    Process.put(:revoked, true)
    assert {:error, _} = WanServices.sync(s, rows(1), [])
    Process.delete(:revoked)
    :ok = PrivateFiles.replace(Path.join([s.profiles.dir, "kea6", "active.conf"]), "static")
    assert {:error, _} = WanServices.sync(s, rows(1), [])
    File.rm!(Path.join([s.profiles.dir, "kea6", "active.conf"]))
    Process.put(:records, %{"gw-em2.pd.home.arpa." => "2001:db8:1:2::1"})
    assert {:error, _} = WanServices.sync(s, rows(1), [])
    Process.delete(:records)
    File.rm!(Path.join([s.profiles.dir, "unbound", "enable-live"]))
    assert {:error, _} = WanServices.sync(s, rows(1), [])
    assert events() == []
    refute File.exists?(journal(s))
  end

  test "a malformed private journal, unsafe device or DNS input never reaches a writer", %{s: s} do
    assert :ok = WanServices.sync(s, rows(1), [])
    sub = Map.merge(s.profiles, %{name: "radvd", dir: Path.join(s.profiles.dir, "radvd")})
    assert {:error, _} = IPv6Live.preflight(sub, "", "invalid", "")
    events()
    forged = Map.put(hd(rows(1)), "dev", "em1;")
    :ok = PrivateFiles.replace(journal(s), JSON.encode!([1, [1000, [forged], []], nil]))
    assert {:error, :recovery_required} = WanServices.sync(s, [], [])
    assert events() == []
    assert {:error, :denied} = LiveCommand.run({:wan_dns, "example.com.", nil})
    assert {:error, :denied} = LiveCommand.run({:wan_dns, "gw-em1.pd.home.arpa.", "invalid"})
  end

  test "grant revocation also quiesces a pending renumber and prevents reactivation", %{s: s} do
    assert :ok = WanServices.sync(s, rows(1), [])
    refute IPv6Live.static_allowed?(s.profiles)
    File.rm!(Path.join([s.profiles.dir, "kea6", "enable-live"]))
    assert {:error, :wan_conflict} = WanServices.sync(s, rows(2), [])
    assert Process.get(:records) == %{}
    assert IPv6Live.static_allowed?(s.profiles)
    refute Process.get("radvd")
    refute Process.get("kea6")
  end

  test "a lost service parent cannot authorize a stop or consume the recovery journal", %{s: s} do
    assert :ok = WanServices.sync(s, rows(1), [])
    foreign = put_in(s.profiles.ipv6.owner, fn _ -> {:error, :unavailable} end)
    assert {:error, :recovery_required} = WanServices.sync(foreign, [], [])
    assert File.exists?(journal(s))
    assert Process.get("kea6") == "82"
    assert :ok = WanServices.sync(s, [], [])
    refute File.exists?(journal(s))
  end

  test "an overdue startup fails without starting either process", %{s: s} do
    assert {:error, :denied} = LiveCommand.run({:wan_ipv6, "radvd", 0})
    assert {:error, :denied} = LiveCommand.run({:wan_child, "radvd", "0"})

    late =
      put_in(s.profiles.check, fn _, _ ->
        Process.put(:now, 1021)
        :ok
      end)

    assert {:error, :wan_conflict} = WanServices.sync(late, rows(1), [])
    assert events() == []
    refute File.exists?(journal(s))
  end

  test "only the remaining, unflagged finite FreeBSD lifetime authorizes publication", %{s: s} do
    Process.put(:now, 1020)

    for observed <- [
          "",
          "pltime 150 vltime 200",
          "tentative pltime 130 vltime 180",
          "deprecated pltime 0 vltime 180",
          "pltime infty vltime infty"
        ] do
      Process.put(:observed, observed)
      assert {:error, :wan_conflict} = WanServices.sync(s, rows(1), [])
      assert events() == []
    end

    Process.put(:observed, "pltime 129 vltime 179")
    assert :ok = WanServices.sync(s, rows(1), [])
  end
end
