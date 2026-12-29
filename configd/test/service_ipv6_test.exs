defmodule GaoSense.Configd.ServiceIPv6Test do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.{ChangeAudit, PrivateFiles, ProfileDeploy, ProfileStore, ServiceProfile}

  @xml """
  <opnsense><interfaces>
    <lan><enable/><if>vtnet0</if><ipaddrv6>2001:db8:1::9</ipaddrv6><subnetv6>64</subnetv6></lan>
    <wan><enable/><if>vtnet1</if><ipaddrv6>2001:db8:3::1</ipaddrv6><subnetv6>48</subnetv6></wan>
  </interfaces></opnsense>
  """
  @pool %{"start" => "2001:db8:1::100", "end" => "2001:db8:1::1ff", "dns" => "2001:db8:1::53"}
  @pd %{"prefix" => "2001:db8:2::", "length" => "56", "size" => "64"}
  @kea %{"interface" => "lan", "lease" => "3600", "dhcp6" => [@pool], "delegation" => [@pd]}
  @ra %{"interface" => "lan", "mode" => "managed", "dns6" => "2001:db8:1::53"}

  defp extra(content), do: String.replace(@xml, "</opnsense>", content <> "</opnsense>")

  test "an IPv6-only link gets a persistent Kea subnet with typed address and delegation pools" do
    assert {:ok, %{content: text} = profile} = ServiceProfile.render("kea6", @kea, @xml)
    assert {:ok, ^profile} = ServiceProfile.render("kea6", JSON.encode!(@kea), @xml)
    %{"Dhcp6" => dhcp} = JSON.decode!(text)
    assert dhcp["valid-lifetime"] == 3600
    assert dhcp["preferred-lifetime"] == 1800
    assert dhcp["lease-database"]["persist"]
    assert dhcp["interfaces-config"]["interfaces"] == ["vtnet0"]

    assert [
             %{
               "interface" => "vtnet0",
               "subnet" => "2001:db8:1::/64",
               "pools" => [%{"pool" => "2001:db8:1::100 - 2001:db8:1::1ff"}],
               "option-data" => [%{"name" => "dns-servers", "data" => "2001:db8:1::53"}],
               "pd-pools" => [
                 %{"prefix" => "2001:db8:2::", "prefix-len" => 56, "delegated-len" => 64}
               ]
             }
           ] = dhcp["subnet6"]

    assert {:ok, %{content: plain}} =
             ServiceProfile.render("kea6", %{@kea | "delegation" => []}, @xml)

    assert [%{"pd-pools" => []}] = JSON.decode!(plain)["Dhcp6"]["subnet6"]
  end

  test "delegation must be a separate, aligned routed network in the permitted size range" do
    for pd <- [
          [%{@pd | "prefix" => "2001:db8:2::1"}],
          [%{@pd | "prefix" => "2001:db8:3:100::"}],
          [%{@pd | "prefix" => "2001:db8:1::"}],
          [%{@pd | "prefix" => "ff02::"}],
          [%{@pd | "length" => "47"}],
          [%{@pd | "size" => "56"}],
          [%{@pd | "size" => "65"}],
          [%{@pd | "length" => 56}],
          [Map.put(@pd, "extra", "1")],
          [@pd, @pd],
          nil
        ] do
      assert {:error, :invalid_parameters} =
               ServiceProfile.render("kea6", %{@kea | "delegation" => pd}, @xml)
    end

    for item <- [
          "<virtualip><vip><subnet>2001:db8:2:ff::1</subnet></vip></virtualip>",
          "<staticroutes><route><network>2001:db8:2:ab::/64</network></route></staticroutes>",
          "<OPNsense><Kea><dhcp6><reservations><reservation><prefix>2001:db8:2::/60</prefix></reservation></reservations></dhcp6></Kea></OPNsense>",
          "<OPNsense><Kea><dhcp6><pd_pools><pd_pool><prefix>2001:db8:2::</prefix><prefix_len>48</prefix_len></pd_pool></pd_pools></dhcp6></Kea></OPNsense>"
        ] do
      assert {:error, :invalid_parameters} = ServiceProfile.render("kea6", @kea, extra(item))
    end
  end

  test "managed, assisted and SLAAC advertisements use the assigned network and explicit resolver" do
    for {mode, managed, autonomous} <- [
          {"managed", "on", "off"},
          {"assisted", "on", "on"},
          {"slaac", "off", "on"}
        ] do
      assert {:ok, %{content: bytes}} =
               ServiceProfile.render("radvd", %{@ra | "mode" => mode}, @xml)

      assert bytes =~ "interface vtnet0 {"
      assert bytes =~ "prefix 2001:db8:1::/64 {"
      assert bytes =~ "AdvManagedFlag #{managed};"
      assert bytes =~ "AdvOtherConfigFlag #{managed};"
      assert bytes =~ "AdvAutonomous #{autonomous};"
      assert bytes =~ "RDNSS 2001:db8:1::53 {"
      assert bytes =~ "AdvDefaultLifetime 90;"
    end
  end

  test "invalid fields, competing providers and non-static links fail before syntax validation" do
    for {name, params} <- [{"radvd", @ra}, {"kea6", @kea}] do
      for xml <- [
            String.replace(@xml, "2001:db8:1::9", "track6"),
            String.replace(@xml, ">64<", ">56<"),
            String.replace(@xml, "vtnet0", "vtnet1"),
            extra("<dnsmasq><dhcp><enable_ra>1</enable_ra></dhcp></dnsmasq>")
          ] do
        assert {:error, :invalid_parameters} = ServiceProfile.render(name, params, xml)
      end

      for input <- [%{params | "interface" => "wan"}, Map.put(params, "path", "/tmp/other")] do
        assert {:error, :invalid_parameters} = ServiceProfile.render(name, input, @xml)
      end
    end

    for input <- [
          %{@ra | "mode" => "other"},
          %{@ra | "dns6" => "fe80::1"},
          %{@ra | "dns6" => "2001:db8::1;"}
        ] do
      assert {:error, :invalid_parameters} = ServiceProfile.render("radvd", input, @xml)
    end

    conflict =
      "<OPNsense><radvd><entries><interface>lan</interface><enabled>1</enabled></entries></radvd></OPNsense>"

    assert {:error, :invalid_parameters} = ServiceProfile.render("radvd", @ra, extra(conflict))

    for row <- [
          %{@pool | "start" => "2001:db8:1::9"},
          %{@pool | "end" => "2001:db8:2::100"},
          %{@pool | "dns" => "2001:db8:2::53"}
        ] do
      assert {:error, :invalid_parameters} =
               ServiceProfile.render("kea6", %{@kea | "dhcp6" => [row]}, @xml)
    end

    assert {:error, :invalid_parameters} =
             ServiceProfile.render(
               "kea6",
               @kea,
               extra(
                 "<OPNsense><Kea><dhcp6><general><enabled>1</enabled></general></dhcp6></Kea></OPNsense>"
               )
             )
  end

  test "only an explicitly disabled stock service may retain the factory RA and constructor" do
    xml =
      extra(
        "<dnsmasq><enable>0</enable><dhcp><enable_ra>1</enable_ra></dhcp><dhcp_ranges><start_addr>::1000</start_addr><constructor>lan</constructor></dhcp_ranges></dnsmasq>"
      )

    for {name, params} <- [{"radvd", @ra}, {"kea6", @kea}] do
      assert {:ok, _} = ServiceProfile.render(name, params, xml)

      for value <- ["1", "", "false"] do
        assert {:error, :invalid_parameters} =
                 ServiceProfile.render(name, params, String.replace(xml, ">0<", ">#{value}<"))
      end
    end
  end

  @tag :tmp_dir
  test "review, private publication and restore stay bound to the XML, with deployment disabled by default",
       %{
         tmp_dir: dir
       } do
    assert {"/usr/local/sbin/kea-dhcp6", ["-t", "/private"]} =
             ProfileStore.command("kea6", "/private")

    assert {"/usr/local/sbin/radvd", ["-c", "-C", "/private"]} =
             ProfileStore.command("radvd", "/private")

    uid = File.stat!(dir).uid
    audit = %{dir: Path.join(dir, "audit"), uid: uid}

    store = %{
      dir: Path.join(dir, "store"),
      uid: uid,
      read: fn -> {:ok, @xml} end,
      live: %{},
      check: fn name, path ->
        assert name in ~w(kea6 radvd)
        assert {:ok, _} = PrivateFiles.read(path, uid, 4096)
        :ok
      end
    }

    stale = %{store | read: fn -> {:ok, String.replace(@xml, "vtnet0", "vtnet3")} end}
    run = fn st, args -> ProfileStore.request(st, args, audit, :web) end

    for {name, first, second} <- [
          {"kea6", @kea, %{@kea | "delegation" => []}},
          {"radvd", @ra, %{@ra | "mode" => "assisted"}}
        ] do
      for params <- [first, second] do
        json = JSON.encode!(params)
        assert {:ok, %{sha256: sha, validated: true}} = run.(store, ["profile_plan", name, json])
        assert {:error, :stale_preview} = run.(stale, ["profile_publish", name, sha, json])
        assert {:ok, _} = run.(store, ["profile_publish", name, sha, json])
      end

      assert {:ok, %{deployable: false, params: ^second}} = run.(store, ["profile_history", name])
      assert {:ok, %{params: nil}} = run.(stale, ["profile_history", name])
      assert {:error, _} = run.(store, ["profile_preview", name])
      assert {:ok, %{sha256: sha, restorable: true}} = run.(store, ["profile_compare", name, "1"])
      assert {:error, :unavailable} = run.(stale, ["profile_restore", name, "1", sha])
      assert {:ok, _} = run.(store, ["profile_restore", name, "1", sha])
      assert {:ok, %{params: ^first, current: bytes}} = run.(store, ["profile_history", name])

      assert {:ok, [%{"target" => ^name, "action" => "profile.restore"} | _]} =
               ChangeAudit.activity(audit)

      # Inactive drafts never lock interface edits. An active journal must reproduce its exact bytes.
      assert ProfileDeploy.compatible_dhcp?(store, elem(stale.read.(), 1))
      journal = Path.join([store.dir, name, "deployment.json"])
      :ok = PrivateFiles.replace(journal, JSON.encode!(%{active: bytes, pending: nil}))
      assert ProfileDeploy.compatible_dhcp?(store, @xml)
      refute ProfileDeploy.compatible_dhcp?(store, elem(stale.read.(), 1))
      File.rm!(journal)
    end
  end
end
