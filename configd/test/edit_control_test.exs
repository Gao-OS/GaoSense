defmodule GaoSense.Configd.EditControlTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.{EditControl, PFPreviewCLI}

  @secret "one-time-test-secret-for-the-editor"
  @login "separate-password-for-console-auth"
  @ticket String.duplicate("a", 48)

  @tag :tmp_dir
  test "the operator password is distinct, private, reloadable and required for every frame", %{
    tmp_dir: dir
  } do
    file = Path.join(dir, "operator")
    login = Path.join(dir, "login")
    uid = File.stat!(dir).uid
    authorized = fn value -> EditControl.verify(value, file, login, uid) end

    for {path, data} <- [{login, @login}, {file, @secret}] do
      File.write!(path, data <> "\n")
      File.chmod!(path, 0o600)
    end

    assert authorized.(@secret)
    refute authorized.(@login)
    refute authorized.("")
    refute authorized.(@secret <> "\n")
    refute EditControl.verify(@secret, file, login, uid + 1)
    File.chmod!(file, 0o640)
    refute authorized.(@secret)
    File.chmod!(file, 0o600)
    File.write!(file, @login)
    refute authorized.(@login)
    refute authorized.(@secret)
    File.rm!(file)
    File.ln_s!(login, file)
    refute authorized.(@secret)
  end

  defp send_request(args, password \\ @secret) do
    request = fn data ->
      send(self(), {:request, data})
      {:ok, :accepted}
    end

    compile = fn "plan" -> {:ok, %{content: "private", rules: 4}} end

    JSON.encode!([1, password, args])
    |> EditControl.handle(&(&1 == @secret), request, compile)
    |> JSON.decode!()
  end

  test "allow only reviewed verbs with explicit authentication" do
    for args <- [
          ["status"],
          ["audit"],
          ~w(report_live filter.diag.info),
          ~w(report_live interface.gateways.list),
          ~w(report_live unbound.dumpcache),
          ["profile_plan", "kea", "{}"],
          ["profile_plan", "kea6", "{}"],
          ["profile_publish", "radvd", String.duplicate("0", 64), "{}"],
          ~w(profile_history radvd),
          ~w(profile_preview kea6),
          ["profile_deploy", "radvd", String.duplicate("f", 64)],
          ~w(profile_compare kea6 1),
          ["profile_restore", "kea6", "1", String.duplicate("f", 64)],
          ~w(leases dnsmasq),
          ~w(leases kea),
          ~w(profile_history unbound),
          ~w(profile_compare kea 1),
          ["profile_restore", "kea", "1", String.duplicate("f", 64)],
          ~w(profile_preview dnsmasq),
          ~w(profile_preview unbound),
          ["profile_deploy", "kea", String.duplicate("f", 64)],
          ~w(batch_preview unbound dnsmasq),
          ~w(batch_preview kea6 radvd),
          ~w(batch_preview unbound kea6 radvd),
          ["batch_deploy", "kea6", "radvd", String.duplicate("a", 64)],
          ["batch_deploy", "unbound", "kea6", "radvd", String.duplicate("a", 64)],
          ["batch_deploy", "unbound", "kea", String.duplicate("f", 64)],
          ["profile_deploy", "dnsmasq", String.duplicate("f", 64)],
          ["profile_publish", "dnsmasq", String.duplicate("0", 64), "{}"],
          ["service", "monit", "restart"],
          ~w(service cron restart),
          ~w(service syslog reload),
          ~w(service netflow.aggregate stop),
          ~w(persist 0 vlan-add igb0 11),
          ["restore", "0"],
          ["confirm", @ticket],
          ["cancel", @ticket]
        ] do
      assert [1, "error", "denied"] = send_request(args, @login)
      refute_received {:request, _}
      assert [1, "ok", "accepted"] = send_request(args)
      assert_received {:request, ^args}
    end

    for args <- [
          ["drain"],
          ~w(report_live filter.flush.states),
          ~w(report_live wireguard.show),
          ~w(report_live unbound.stats reset),
          ["history"],
          ~w(leases unbound),
          ~w(profile_compare kea ../1),
          ~w(profile_restore kea 1 bad),
          ~w(profile_preview system),
          ~w(leases kea6),
          ~w(batch_preview unbound kea6),
          ~w(batch_preview radvd kea6),
          ~w(batch_preview unbound kea6 radvd radvd),
          ~w(batch_deploy unbound kea6 radvd short),
          ["profile_deploy", "custom", String.duplicate("f", 64)],
          ~w(batch_preview dnsmasq kea),
          ~w(batch_preview unbound unbound),
          ~w(batch_deploy unbound kea short),
          ~w(events),
          ~w(service syslog stop),
          ~w(service cron stop),
          ~w(service openssh restart),
          ["service", "unbound", "restart"],
          ["service", "kea", "status"],
          ["service", "kea", "restart", "--force"],
          ["profile_plan", "kea", String.duplicate("x", 4097)],
          ["profile_publish", "../kea", String.duplicate("0", 64), "{}"],
          ["firewall", "0", String.duplicate("a", 64)],
          ["status", nil],
          ["confirm", "bad"],
          ~w(stage 0 alias-add igb0 192.168.0.2/32),
          ~w(persist 0 arbitrary igb0 argument),
          ["plan", String.duplicate("a", 65_537)],
          ["status", "extra"],
          ["run", "id"]
        ] do
      assert [1, "error", "invalid_request"] = send_request(args)
      refute_received {:request, _}
    end
  end

  @tag :tmp_dir
  test "console activity is bounded and omits all private audit details", %{tmp_dir: dir} do
    alias GaoSense.Configd.ChangeAudit
    audit = %{dir: Path.join(dir, "audit"), uid: File.stat!(dir).uid}
    for _ <- 1..20, do: :ok = ChangeAudit.record(audit, :web, "profile.publish", "kea", :ok)
    :ok = ChangeAudit.record(audit, :local, "network.confirm", "address-set", :ok)
    :ok = ChangeAudit.record(audit, :web, "profile.publish", "private", :ok)
    :ok = ChangeAudit.record(audit, :system, "profile.rollback", "unbound", :started)
    :ok = ChangeAudit.record(audit, :web, "profile.batch", "unbound.dnsmasq", :failed)
    reject = fn _ -> flunk("must not route to the writer or password handler") end

    frame = fn data ->
      EditControl.handle(JSON.encode!(data), reject, reject, reject, audit) |> JSON.decode!()
    end

    assert [1, "ok", [first, second | _] = rows] = frame.([1, "events"])
    assert length(rows) == 16
    assert first["target"] == "unbound.dnsmasq" and first["outcome"] == "failed"
    assert second["action"] == "profile.rollback"
    assert Enum.all?(rows, &(Enum.sort(Map.keys(&1)) == ~w(action outcome seq target time)))
    assert Enum.map(rows, & &1["seq"]) == [24, 23 | Enum.to_list(20..7//-1)]
    assert [1, "error", "denied"] = frame.([1, "audit"])
    assert [1, "error", "denied"] = frame.([1, "events", "detail"])
  end

  test "only a digest and counts leave the privileged compiler and trials re-submit the exact draft" do
    sha = PFPreviewCLI.digest("private")
    assert [1, "ok", %{"sha256" => ^sha, "rules" => 4} = preview] = send_request(["plan", "plan"])
    refute Map.has_key?(preview, "content")
    refute_received {:request, _}
    assert [1, "ok", "accepted"] = send_request(["firewall", "0", sha, "plan"])
    assert_received {:request, {:web_policy, "0", ^sha, "plan"}}
  end
end
