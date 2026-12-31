# Runs as the web UID with a one-use credential piped from the fixture.
password = IO.read(:stdio, :line) |> String.trim()
true = byte_size(password) == 64
{:error, :eacces} = File.read("/usr/local/etc/gaosense.operator")
{:error, :eacces} = File.ls("/usr/local/etc/gaosense-audit")

request = fn args ->
  {:ok, socket} =
    :gen_tcp.connect(
      {:local, "/var/run/gaosense-control/edit.sock"},
      0,
      [:binary, active: false, packet: 4, packet_size: 16384],
      1_000
    )

  :ok = :gen_tcp.send(socket, JSON.encode!([1, password, args]))
  {:ok, raw} = :gen_tcp.recv(socket, 0, 32_000)
  :gen_tcp.close(socket)
  JSON.decode!(raw)
end

[1, "error", "invalid_request"] = request.(~w(service syslog stop))
[1, "error", "invalid_request"] = request.(~w(service openssh restart))
[1, "error", "denied"] = request.(~w(service netflow.aggregate restart))
[1, "ok", %{"status" => "running"}] = request.(~w(service netflow.aggregate start))
[1, "ok", %{"status" => "stopped"}] = request.(~w(service netflow.aggregate stop))
[1, "error", "denied"] = request.(~w(report_live unbound.stats))
[1, "error", "invalid_request"] = request.(~w(report_live filter.flush.states))

[1, "ok", %{"name" => "interface.gateways.list", "origin" => "live", "value" => gateways}] =
  request.(~w(report_live interface.gateways.list))

true = is_list(gateways)

for {operation, status} <- [{"start", "running"}, {"restart", "running"}, {"stop", "stopped"}] do
  [1, "ok", %{"service" => "kea", "operation" => ^operation, "status" => ^status}] =
    request.(["service", "kea", operation])
end

[
  1,
  "ok",
  [%{"origin" => "web", "action" => "service.stop", "outcome" => "ok", "target" => "kea"} | _]
] = request.(["audit"])

IO.puts("Verified approval socket, unprivileged service control and private audit")

[1, "ok", %{"status" => "running"}] = request.(~w(service syslog start))
[1, "ok", %{"status" => "running"}] = request.(~w(service syslog reload))
IO.puts("Verified exact service grant and rejected unlisted verbs")
