defmodule GaoSense.Configd.KeyStage do
  @moduledoc """
  Generate unused VPN keys for manual pickup by root. Never return key
  material, accept a path, install a key or modify the active configuration.
  """
  alias GaoSense.Configd.{Limited, PrivateFiles}

  @vault %{dir: "/var/run/gaosense-keys", uid: 0}
  @slots 8

  def generate(name, args), do: stage(name, args, @vault, &run/2)

  @doc false
  def stage(name, args, vault, run) do
    sensitive = Process.flag(:sensitive, true)

    try do
      with {:ok, kind} <- select(name, args),
           :ok <- PrivateFiles.directory(vault),
           {:ok, path} <- free_slot(vault.dir) do
        body = JSON.encode!(key(kind, run))
        # Link a complete 0600 file to an unoccupied slot. Even simultaneous
        # invocations cannot replace an existing secret or exceed eight slots.
        case PrivateFiles.temporary(vault.dir, body, &File.ln(&1, path)) do
          :ok -> {:ok, %{staged: true, file: Path.basename(path)}}
          _ -> {:error, :storage}
        end
      end
    rescue
      _ -> {:error, :unavailable}
    catch
      _, _ -> {:error, :unavailable}
    after
      Process.flag(:sensitive, sensitive)
    end
  end

  defp select("wireguard.gen_psk", []), do: {:ok, :psk}
  defp select("wireguard.gen_keypair", []), do: {:ok, :pair}

  defp select("openvpn.genkey", [kind]) when kind in ~w(secret tls-auth tls-crypt),
    do: {:ok, kind}

  defp select(_, _), do: {:error, :invalid_parameters}

  defp free_slot(dir) do
    Enum.find_value(1..@slots, {:error, :storage}, fn index ->
      path = Path.join(dir, "key-#{index}.json")
      if File.lstat(path) == {:error, :enoent}, do: {:ok, path}
    end)
  end

  defp key(:psk, run), do: %{psk: Base.encode64(wg("genpsk", run))}

  defp key(:pair, run) do
    private = wg("genkey", run)
    {public, _} = :crypto.generate_key(:ecdh, :x25519, private)
    %{privkey: Base.encode64(private), pubkey: Base.encode64(public)}
  end

  defp key(kind, run) do
    {body, 0} = run.("/usr/local/sbin/openvpn", ["--genkey", kind])

    [_, key] =
      Regex.run(
        ~r/\A(?:#[^\n]*\n)*(-----BEGIN OpenVPN Static key V1-----\n(?:[0-9A-Fa-f]{32}\n){16}-----END OpenVPN Static key V1-----)\n?\z/,
        body
      )

    %{type: kind, key: key}
  end

  defp wg(verb, run) do
    {body, 0} = run.("/usr/bin/wg", [verb])
    {:ok, <<_::256>> = bytes} = Base.decode64(String.trim_trailing(body, "\n"))
    bytes
  end

  defp run(command, args) do
    System.cmd(command, args, stderr_to_stdout: true, into: %Limited{limit: 4096})
  end
end
