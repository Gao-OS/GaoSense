defmodule GaoSense.Configd.SystemAlerts do
  @moduledoc """
  Passive OPNsense indicators. Check metadata only, never log contents,
  crash files or snippets. Unknown and absent are distinct.
  """

  @files [
    {:firewall, "/tmp/rules.error", :error},
    {:php_errors, "/var/lib/php/tmp/PHP_errors.log", :error},
    {:unbound_blocklist, "/var/unbound/data/dnsbl_format_warning", :warning},
    {:resolver_override, "/etc/resolv.conf.local", :notice}
  ]
  @directories [
    {:dnsmasq_override, "/usr/local/etc/dnsmasq.conf.d", ".conf"},
    {:ids_override, "/usr/local/etc/suricata/conf.d", ".yaml"},
    {:swanctl_override, "/usr/local/etc/swanctl/conf.d", ".conf"},
    {:strongswan_override, "/usr/local/etc/strongswan.opnsense.d", ".conf"},
    {:monit_override, "/usr/local/etc/monit.opnsense.d", ".conf"},
    {:openssh_override, "/usr/local/etc/ssh/sshd_config.d", ".conf"}
  ]

  def collect(stat \\ &File.lstat/1, ls \\ &File.ls/1) do
    files =
      Map.new(@files, fn {id, path, severity} ->
        value =
          case stat.(path) do
            {:ok, %{type: :regular, uid: 0}} -> severity
            {:ok, %{type: :regular}} when id == :php_errors -> severity
            {:error, :enoent} -> :ok
            _ -> :unknown
          end

        {id, value}
      end)

    crash =
      directory(
        "/var/crash",
        :warning,
        stat,
        ls,
        &String.starts_with?(&1, ["vmcore", "textdump"])
      )

    Enum.reduce(@directories, Map.put(files, :crash, crash), fn {id, dir, ext}, acc ->
      value =
        directory(dir, :notice, stat, ls, fn name ->
          not String.starts_with?(name, ".") and String.ends_with?(name, ext)
        end)

      Map.put(acc, id, value)
    end)
  end

  defp directory(dir, severity, stat, ls, match?) do
    case stat.(dir) do
      {:ok, %{type: :directory, uid: 0, mode: mode}} when Bitwise.band(mode, 0o022) == 0 ->
        case ls.(dir) do
          {:ok, names} when length(names) <= 512 ->
            if Enum.any?(names, match?), do: severity, else: :ok

          _ ->
            :unknown
        end

      {:error, :enoent} ->
        :ok

      _ ->
        :unknown
    end
  end
end
