defmodule GaoSense.Local do
  @moduledoc """
  Unprivileged observations on the OPNsense host, independent of its API.

  Interface status reflects IFF_UP, not carrier or connectivity. Process names
  are observations only. They say nothing about daemon health, and absence is
  inconclusive when FreeBSD restricts visibility. No row authorizes an action.
  """

  @metadata "/usr/local/opnsense/version/core"
  @metadata_limit 65_536
  @daemons [
    {"dnsmasq", "DNS and DHCP"},
    {"dpinger", "Gateway monitoring"},
    {"kea-dhcp4", "Kea DHCPv4"},
    {"lighttpd", "Web server"},
    {"ntpd", "Network time"},
    {"sshd", "Secure shell"},
    {"syslog-ng", "System logging"},
    {"unbound", "DNS resolver"}
  ]

  @type interface :: %{
          name: String.t(),
          description: String.t(),
          status: :running | :stopped | :unknown
        }
  @type snapshot :: %{
          version: String.t(),
          interfaces: [interface()],
          services: [GaoSense.OPNsense.service()],
          visibility: :full | :restricted
        }

  @spec snapshot() ::
          {:ok, snapshot()} | {:error, :unsupported | :unavailable | :invalid_response}
  def snapshot, do: snapshot(:os.type(), &read/1)

  @doc false
  def snapshot({:unix, :freebsd}, read) do
    with {:ok, metadata} <- read.(:metadata),
         {:ok, version} <- version(metadata),
         {:ok, [_ | _] = devices} <- read.(:interfaces) do
      interfaces = devices |> Enum.map(&interface/1) |> Enum.sort_by(& &1.name)
      {visibility, services} = processes(read)

      {:ok,
       %{version: version, interfaces: interfaces, visibility: visibility, services: services}}
    else
      {:error, :invalid_response} -> {:error, :invalid_response}
      _ -> {:error, :unavailable}
    end
  end

  def snapshot(_, _), do: {:error, :unsupported}

  defp read(:metadata),
    do: File.open(@metadata, [:read, :binary], &IO.binread(&1, @metadata_limit + 1))

  defp read(:interfaces), do: :inet.getifaddrs()

  defp read(:processes) do
    # Host only. Collect neither argument vectors nor process environments.
    command(["/bin/ps", "--libxo", "json", "-J", "0", "-o", "pid,state,ucomm"])
  end

  defp read(:visibility) do
    command(["/sbin/sysctl", "-n", "security.bsd.see_other_uids", "security.bsd.see_other_gids"])
  end

  defp command(args) do
    # Fixed executable and arguments. Avoid passing console secrets to children.
    env = for {name, _} <- System.get_env(), do: {name, nil}

    case System.cmd("/bin/timeout", ["-k", "1", "2" | args], env: env, stderr_to_stdout: true) do
      {data, 0} when byte_size(data) <= 2_097_152 -> {:ok, data}
      _ -> :error
    end
  rescue
    ErlangError -> :error
  end

  defp version(data) do
    with true <- is_binary(data) and byte_size(data) <= @metadata_limit,
         %{"product_name" => "OPNsense", "product_version" => value} <- decode(data),
         true <- is_binary(value) and byte_size(value) in 1..128,
         true <- Regex.match?(~r/\A[0-9][a-zA-Z0-9._,+~-]*\z/, value) do
      {:ok, value}
    else
      _ -> {:error, :invalid_response}
    end
  end

  defp decode(data) do
    :json.decode(data)
  rescue
    _ -> :error
  end

  @doc false
  def interface({name, opts}) do
    status =
      case Enum.uniq(for {:flags, flags} <- opts, do: :up in flags) do
        [true] -> :running
        [false] -> :stopped
        _ -> :unknown
      end

    addresses = for {:addr, ip} <- opts, uniq: true, do: to_string(:inet.ntoa(ip))
    description = if addresses == [], do: "No addresses", else: Enum.join(addresses, ", ")
    %{name: to_string(name), status: status, description: description}
  end

  defp processes(read) do
    rows =
      with {:ok, data} <- read.(:processes),
           %{"process-information" => %{"process" => rows}} when is_list(rows) <- decode(data),
           true <- Enum.all?(rows, &valid_row?/1) do
        rows
      else
        _ -> []
      end

    visible = Enum.any?(rows, &(&1["pid"] in [1, "1"])) and read.(:visibility) == {:ok, "1\n1\n"}
    visibility = if visible, do: :full, else: :restricted
    states = Enum.group_by(rows, & &1["accounting-name"], & &1["state"])

    services =
      for {name, description} <- @daemons do
        status = process_status(Map.get(states, name, []), visibility)
        %{name: name, description: description, status: status, locked: true}
      end

    {visibility, services}
  end

  defp valid_row?(%{"pid" => _, "accounting-name" => name, "state" => <<_, _::binary>>}),
    do: is_binary(name)

  defp valid_row?(_), do: false

  defp process_status([], :full), do: :stopped

  defp process_status(states, _) do
    # Exclude stopped, exiting and zombie processes. One active instance suffices.
    active? = Enum.any?(states, &Regex.match?(~r/\A[ISRDLW][^E]*\z/, &1))
    if active?, do: :running, else: :unknown
  end
end
