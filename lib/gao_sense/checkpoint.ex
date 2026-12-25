defmodule GaoSense.Checkpoint do
  @moduledoc """
  Stores the last confirmed revision for one writer in a trusted private directory.

  Each file contains a 32-byte SHA-256 checksum and a versioned JSON array.
  The checksum detects accidental corruption. It provides no authentication.
  Publication is atomic on a local filesystem supporting hard links and rename.
  The directory is not synced, so power loss can still lose an update.
  """

  alias GaoSense.Policy

  @version 1
  @corrupt {:error, :corrupt_checkpoint}

  @doc "Publishes revision zero only if the destination does not exist."
  @spec create(Path.t(), Policy.config()) :: :ok | {:error, atom()}
  def create(path, config), do: publish(path, 0, config, &File.ln/2)

  @doc "Atomically publishes a confirmed revision. The caller orders revisions."
  @spec replace(Path.t(), non_neg_integer(), Policy.config()) :: :ok | {:error, atom()}
  def replace(path, revision, config) when is_integer(revision) and revision >= 0 do
    publish(path, revision, config, &File.rename/2)
  end

  def replace(_, _, _), do: {:error, :invalid_revision}

  @spec read(Path.t()) :: {:ok, non_neg_integer(), Policy.config()} | {:error, atom()}
  def read(path) do
    with {:ok, data} <- File.read(path) do
      decode(data)
    end
  end

  defp publish(path, revision, config, install) do
    with {:ok, _} <- Policy.render(config) do
      publish_bytes(path, encode(revision, config), install)
    end
  end

  defp publish_bytes(path, data, install) do
    suffix = Base.url_encode64(:crypto.strong_rand_bytes(12))
    temp = Path.join(Path.dirname(path), ".checkpoint-" <> suffix)

    with {:ok, file} <- File.open(temp, [:write, :binary, :raw, :exclusive]) do
      try do
        result =
          with :ok <- File.chmod(temp, 0o600), :ok <- :file.write(file, data) do
            :file.sync(file)
          end

        closed = File.close(file)
        with :ok <- result, :ok <- closed, do: install.(temp, path)
      after
        File.rm(temp)
      end
    end
  end

  defp encode(revision, config) do
    body =
      :json.encode([
        @version,
        revision,
        config.wan,
        config.lan,
        config.lan_cidr,
        config.management_ip,
        config.management_port
      ])

    [:crypto.hash(:sha256, body), body]
  end

  defp decode(<<digest::binary-size(32), body::binary>>) do
    with ^digest <- :crypto.hash(:sha256, body),
         [@version, revision, wan, lan, cidr, ip, port]
         when is_integer(revision) and revision >= 0 <- :json.decode(body),
         config = %{wan: wan, lan: lan, lan_cidr: cidr, management_ip: ip, management_port: port},
         {:ok, _} <- Policy.render(config) do
      {:ok, revision, config}
    else
      _ -> @corrupt
    end
  rescue
    ErlangError -> @corrupt
  end

  defp decode(_), do: @corrupt
end
