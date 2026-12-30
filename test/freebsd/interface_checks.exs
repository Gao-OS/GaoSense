# Exercise every extra read as the ordinary web service user.
alias GaoSense.Configd.{ActionRegistry, Client}
{:ok, %{actions: actions}} = Client.compatibility()
{:error, :invalid_parameters} = Client.invoke("interface.stream.traffic", ["0"])
{:error, :invalid_parameters} = Client.invoke("interface.wlan.regdomain", ["/etc/regdomain.xml"])
{:error, :invalid_parameters} = Client.invoke("interface.settings.gen_duid", ["-a"])

# Live rates are a local operator read. The socket has no capture mode.
{:error, :invalid_parameters} = Client.invoke("interface.show.top", ["--live", "lan"])
{:error, :unavailable} = Client.invoke("interface.show.top", ["--recent"])

sockets = fn %{
               "total" => total,
               "protocols" => protocols,
               "visibility" => visibility,
               "entries" => entries
             } ->
  visibility == "restricted" and length(entries) == total and
    Enum.sum(Map.values(protocols)) == total
end

checks = [
  {"interface.list.assign-opts", [],
   fn data ->
     Enum.any?(data, fn {_, row} ->
       is_boolean(row["up"]) and is_binary(row["mac"]) and byte_size(row["mac"]) == 17
     end)
   end},
  {"interface.list.media-opts", [],
   fn data ->
     is_map(data) and
       Enum.all?(data, fn {name, row} -> row["value"] == name and row["ifs"] != [] end)
   end},
  {"interface.list.wlan-adapters", [], &is_map/1},
  {"interface.wlan.regdomain", ["country"], &(&1["US"] == "United States (US fcc)")},
  {"interface.settings.gen_duid", [],
   fn data ->
     byte_size(data["ll"]) == 29 and byte_size(data["llt"]) == 41 and
       byte_size(data["uuid"]) == 53 and byte_size(data["en"]) == 41
   end},
  {"interface.show.top", [], &(&1["scope"] == "interfaces" and is_list(&1["ranked"]))},
  {"interface.stream.traffic", ["1"], &(is_map(&1["interfaces"]) and &1["elapsed_ms"] >= 1000)},
  {"interface.show.carp", [], &(is_boolean(&1["available"]) and is_integer(&1["carp_vips"]))},
  {"interface.show.sockets", [], sockets},
  {"interface.dump.sockstat", [], sockets},
  {"interface.show.netisr", [], &match?(%{"protocols" => [_ | _], "work" => [_ | _]}, &1)}
]

registered =
  for a <- actions,
      ActionRegistry.support(a) in [:native, :partial],
      ActionRegistry.lookup(a.name).handler == :interface_extra,
      do: a.name

true = Enum.sort(registered) == Enum.sort(for {name, _, _} <- checks, do: name)

results =
  for {name, args, check} <- checks do
    outcome =
      case Client.invoke(name, args) do
        {:ok, %{value: data}} ->
          try do
            check.(data)
          rescue
            _ -> false
          end

        {:error, reason} ->
          reason
      end

    IO.puts("#{name} -> #{inspect(outcome)}")
    outcome == true
  end

true = Enum.all?(results)
{:ok, %{value: %{"fcc" => "FCC"}}} = Client.invoke("interface.wlan.regdomain", ["domain"])

{:ok,
 %{
   value: %{"scope" => "hosts", "ranked" => [%{"address" => "192.0.2.10", "total_bytes" => 1200}]}
 }} =
  Client.invoke("interface.show.top", ["--hosts", "lan"])

for name <- ["system.cpu.stream", "interface.stream.traffic"] do
  {:ok, stream} = Client.stream(name, 1, 2)
  [{:ok, first}, {:ok, last}] = Enum.to_list(stream)
  true = DateTime.compare(first.sampled_at, last.sampled_at) == :lt
end

IO.puts("Verified additional passive interface diagnostics")
