defmodule GaoSense.Configd.ActionNormalizationTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{ActionEnvironment, Config, SystemAlerts, SystemInfo, SystemStatus}

  @base """
  [main]
  socket_filename:/var/run/configd.socket
  [environment]
  PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
  REQUESTS_CA_BUNDLE=/usr/local/etc/ssl/cert.pem
  HOME=/
  """

  test "read the effective case-sensitive environment without disclosing settings or credentials" do
    overrides = [
      "[environment]\nHOME = /private\nLC_ALL=fr_FR.UTF-8\nhttp_proxy=https://secret",
      "[environment]\nLC_ALL=zh_CN.UTF-8\nHTTP_PROXY=\nSECRET_TOKEN=private\nLANG=password"
    ]

    variables = ActionEnvironment.parse([@base | overrides])

    read = fn
      :action_environment -> variables
      {:environment, "LANG"} -> "C"
      {:environment, "ftp_proxy"} -> "https://secret"
      {:environment, _} -> nil
    end

    %{"LANG" => "C", "ftp_proxy" => true, "action_environment" => result} =
      ActionEnvironment.snapshot(read)

    assert result.source == :configured
    assert result.variables == 8

    assert result.values == %{
             "LC_ALL" => "zh_CN.UTF-8",
             "HOME" => %{set: true, stock: false},
             "REQUESTS_CA_BUNDLE" => %{set: true, stock: true},
             "PATH" => %{set: true, stock: true},
             "http_proxy" => true,
             "HTTP_PROXY" => false
           }

    refute String.contains?(JSON.encode!(result), [
             "secret",
             "private",
             "SECRET_TOKEN",
             "password",
             "/"
           ])
  end

  test "missing environment sections, empty overrides and malformed input are distinct" do
    assert :inherited = ActionEnvironment.parse(["[main]\nfoo:1"])
    assert %{} == ActionEnvironment.parse(["[environment]"])

    for bad <- [
          "[environment]\nLANG=C\nLANG=POSIX",
          "[environment]\n[environment]",
          "X=1",
          "[environment]\nPASSWORD=x\n  invalid",
          "[DEFAULT]\nHOME=/"
        ] do
      assert :unavailable = ActionEnvironment.parse([@base, bad])
    end
  end

  @disk %{severity: :warning}
  @opts %{
    hostwatch_enabled: false,
    development: false,
    no_root: false,
    stock_system_267: false,
    ikev1: true,
    legacy_ikev1: false
  }
  defp passive, do: SystemAlerts.collect(fn _ -> {:error, :enoent} end, fn _ -> flunk() end)
  defp fresh(:live_media), do: :ok
  defp fresh(:root_lock), do: :ok
  defp fresh(:booting), do: :warning
  defp fresh(:proxy), do: :notice
  defp fresh(:unbound), do: :unknown

  test "all stock detector names, global and scoped, preserve priority and missing evidence" do
    passive = %{
      passive()
      | crash: :warning,
        php_errors: :error,
        firewall: :error,
        swanctl_override: :notice
    }

    global = SystemStatus.report(@disk, [], @opts, passive, &fresh/1)
    assert map_size(global.checks) == 12

    assert Enum.sort(Map.keys(global.statuses)) ==
             ~w(crashreporter diskspace firewall livemedia rootlock systembooting unboundblocklist)a

    assert [
             %{id: :systembooting, priority: 1, banner: true},
             %{id: :diskspace, priority: 5},
             %{id: :crashreporter, severity: :error, persistent: false},
             %{id: :firewall, priority: 20}
           ] = global.alerts

    for {path, ids} <- [
          {"/ui/captiveportal/settings", [:captiveportal]},
          {"/ui/core/hasync", [:configdproxyoverride]},
          {"/ui/dnsmasq", [:dnsmasqoverride]},
          {"/ui/hostdiscovery/settings", [:hostdiscovery]},
          {"/ui/ids/policy", [:idsoverride]},
          {"/ui/ipsec/tunnels", [:ipsecikev1, :ipsecoverride]},
          {"/ui/monit", [:monitoverride]},
          {"/system_advanced_admin.php", [:opensshoverride]},
          {"/system_general.php", [:resolvconfoverride]},
          {"/ui/unbound/dnsbl", [:unboundoverride]},
          {"/ui/unbound", []},
          {"/ui/ids/policy-other", []}
        ] do
      result = SystemStatus.report(@disk, [path], @opts, passive, &fresh/1)

      assert Map.drop(result.statuses, Map.keys(global.statuses)) |> Map.keys() |> Enum.sort() ==
               ids

      if :unboundoverride in ids do
        assert result.unknown == [:unboundoverride]
        assert result.coverage == "unknown"
      else
        assert result.unknown == []
      end
    end
  end

  test "status flags come from the bounded XML projection, stock 26.7 omits the IKE detector" do
    {:ok, tree} =
      Config.parse("""
      <opnsense>
        <system><webgui><noroot>1</noroot></webgui><deployment>development</deployment></system>
        <OPNsense>
          <Hostwatch><general><enabled>0</enabled></general></Hostwatch>
          <Swanctl><Connections><Connection><enabled>1</enabled><version>0</version><secret>hidden</secret></Connection></Connections></Swanctl>
        </OPNsense>
        <ipsec><enable/><phase1><iketype>ikev1</iketype></phase1></ipsec>
      </opnsense>
      """)

    assert {:ok,
            %{
              no_root: true,
              hostwatch_enabled: false,
              development: true,
              ikev1: true,
              legacy_ikev1: true
            } = opts} = Config.read_options(tree)

    refute JSON.encode!(opts) =~ "hidden"

    read = fn
      :live_media -> :notice
      :booting -> :ok
      :legacy_ui -> :present
    end

    report = fn values, path ->
      SystemStatus.report(@disk, [path], values, %{passive() | php_errors: :error}, read).statuses
    end

    active = Map.put(opts, :stock_system_267, false)

    assert %{
             diskspace: :ok,
             livemedia: :notice,
             crashreporter: :notice,
             rootlock: :ok,
             ipsecikev1: :notice
           } =
             report.(active, "/ui/ipsec/connections")

    assert %{ipsecikev1: :notice} = report.(%{active | ikev1: false}, "/ui/ipsec/tunnels")
    assert %{hostdiscovery: :warning} = report.(active, "/ui/hostdiscovery/settings")

    refute Map.has_key?(
             report.(%{active | stock_system_267: true}, "/ui/ipsec/tunnels"),
             :ipsecikev1
           )
  end

  test "the Unbound override check ignores stock managed targets" do
    targets = "rules.conf:/usr/local/etc/unbound.opnsense.d/rules.conf\n"
    assert :ok = SystemStatus.unbound(["rules.conf", ".tmp.conf", "notes"], targets)
    assert :notice = SystemStatus.unbound(["rules.conf", "local.conf"], targets)
  end

  test "reject non-path arguments and mutation attempts before reading any system data" do
    for args <- [
          ["dismiss"],
          ["dismiss", "firewall"],
          ["/ui/../etc"],
          ["/ui/path?secret"],
          ["/ui\n"],
          ["/" <> String.duplicate("x", 256)]
        ] do
      assert {:error, :invalid_parameters} = SystemInfo.invoke("system.status", args, nil, nil)
    end
  end
end
