defmodule GaoSense.Configd.ServiceGrant do
  @moduledoc "Boot-local, deny-by-default grants. The Web and console-only SSH lists are disjoint."
  import Bitwise, only: [band: 2]
  alias GaoSense.Configd.{ActionRegistry, PrivateFiles}

  @dir "/var/run/gaosense-gateway"

  def web?(action, dir \\ @dir, uid \\ 0) do
    with {:ok, bytes} <- marker(dir, uid, "enable-service-web"),
         lines = String.split(String.replace_suffix(bytes, "\n", ""), "\n"),
         true <- Enum.uniq(lines) == lines,
         true <- Enum.all?(lines, &(&1 in ActionRegistry.web_grants())) do
      action in lines
    else
      _ -> false
    end
  end

  def ssh?(verb, bytes, dir \\ @dir, uid \\ 0) when verb in ~w(start restart stop) do
    digest = :crypto.hash(:sha256, bytes) |> Base.encode16(case: :lower)
    marker(dir, uid, "enable-openssh") == {:ok, "openssh.#{verb} #{digest}\n"}
  end

  defp marker(dir, uid, name) do
    file = Path.join(dir, name)

    with {:ok, %{type: :directory, uid: ^uid, mode: m}} <- File.lstat(dir),
         0o700 <- band(m, 0o7777),
         {:ok, %{inode: i, ctime: t}} <- File.lstat(file),
         {:ok, body} <- PrivateFiles.read(file, uid, 256),
         {:ok, %{inode: ^i, ctime: ^t}} <- File.lstat(file) do
      {:ok, body}
    else
      _ -> :error
    end
  end
end
