defmodule GaoSense.Configd.PFPreviewCLI do
  @moduledoc "Root-only offline preview. The installed checker never loads rules."
  alias GaoSense.Configd.{NetworkConfig, Limited, PFPlan}
  import Bitwise, only: [band: 2]

  @directory "/var/db/gaosense-pf"

  def run do
    Process.flag(:sensitive, true)

    result =
      try do
        with {:ok, plan} <- input(System.get_env("GAOSENSE_PF")),
             {:ok, xml} <- read_source(),
             :ok <- ensure_directory() do
          publish(xml, @directory, &syntax_check/1, plan)
        end
      catch
        _, _ -> {:error, :unavailable}
      end

    case result do
      {:ok, counts} ->
        IO.puts(JSON.encode!(counts))

      {:error, reason} ->
        IO.puts(:stderr, "PF preview failed (#{reason})")
        System.halt(1)
    end
  end

  defp input("preview"), do: {:ok, nil}

  defp input("plan") do
    case IO.read(:stdio, 65_537) do
      data when is_binary(data) and byte_size(data) in 1..65_536 -> {:ok, data}
      _ -> {:error, :invalid_plan}
    end
  end

  defp input(_), do: {:error, :invalid_parameters}

  def digest(data), do: :crypto.hash(:sha256, data) |> Base.encode16(case: :lower)

  # Rebuild the preview before admission. The SHA covers both the rendered
  # policy and the exact appliance snapshot used for interface resolution.
  def candidate(sha) do
    with {:ok, xml} <- read_source(),
         :ok <- ensure_directory(),
         {:ok, preview} <- private_read(Path.join(@directory, "filter.preview"), 0),
         do: verify_candidate(xml, preview, sha)
  end

  def private_read(path, uid) do
    with {:ok, %{type: :regular, uid: ^uid, links: 1, mode: mode, size: size}} <-
           File.lstat(path),
         true <- band(mode, 0o7777) == 0o600 and size in 1..393_216,
         {:ok, data} when is_binary(data) and byte_size(data) == size <-
           File.open(path, [:read, :binary], &IO.binread(&1, size + 1)) do
      {:ok, data}
    else
      _ -> {:error, :storage}
    end
  end

  @doc false
  def verify_candidate(xml, preview, sha) do
    with true <- digest(preview) == sha,
         ["# source " <> source | lines] <- String.split(preview, "\n"),
         true <- digest(xml) == source,
         encoded = for("# plan " <> chunk <- lines, do: chunk),
         plan = if(encoded != [], do: Base.decode64!(Enum.join(encoded))),
         {:ok, %{content: ^preview}} <- build(xml, plan) do
      {:ok, preview}
    else
      _ -> {:error, :stale_preview}
    end
  rescue
    _ -> {:error, :stale_preview}
  end

  @doc false
  def build(xml, plan) do
    with {:ok, policy} <- PFPlan.compile(xml, plan) do
      # Short comment lines stay within the PF parser's line limit.
      meta =
        if plan do
          for chunk <- String.codepoints(Base.encode64(plan)) |> Enum.chunk_every(128),
              do: ["# plan ", chunk, "\n"]
        else
          []
        end

      bytes = IO.iodata_to_binary(["# source ", digest(xml), "\n", meta, policy.content])
      {:ok, %{policy | content: bytes}}
    end
  end

  # The web operator has no access to the on-disk CLI preview. Recompile
  # the submitted plan inside the writer and require the reviewed digest.
  def web_plan(plan) when is_binary(plan) do
    with {:ok, xml} <- read_source(), do: build(xml, plan)
  end

  def revalidate(bytes) do
    with {:ok, xml} <- read_source(), do: revalidate(xml, bytes)
  end

  @doc false
  def revalidate(xml, bytes) do
    # OPNsense rewrites unrelated XML at boot. Recompile the original
    # input with today's assignments, allowing only the source hash to change.
    with ["# source " <> original, policy] <- String.split(bytes, "\n", parts: 2),
         true <- Regex.match?(~r/\A[a-f0-9]{64}\z/, original),
         rebuilt = "# source " <> digest(xml) <> "\n" <> policy,
         {:ok, ^rebuilt} <- verify_candidate(xml, rebuilt, digest(rebuilt)) do
      :ok
    else
      _ -> {:error, :stale_preview}
    end
  end

  # The index reveals only counts and stable program identities. Do not
  # compile eight policies or read private XML just to list old versions.
  # A later open still requires full validation against today's XML.
  def describe(bytes) do
    sha = digest(bytes)

    with [_ | _] = chunks <- for("# plan " <> part <- String.split(bytes, "\n"), do: part),
         {:ok, json} when byte_size(json) in 1..65_536 <- Base.decode64(Enum.join(chunks)),
         {:ok, plan} <- PFPlan.decode(json),
         :ok <- GaoSense.FirewallPlan.validate(plan) do
      %{
        sha256: sha,
        kind: "portable",
        counts: Enum.map(~w(aliases rules nat forwards), &length(plan[&1]))
      }
    else
      _ ->
        kind = if bytes == "# Empty GaoSense anchor\n", do: "empty", else: "generated"
        %{sha256: sha, kind: kind, counts: []}
    end
  end

  # Recover only the typed source of a confirmed portable plan. Plain
  # generated previews and arbitrary PF source are never editable input.
  def editable(xml, bytes) do
    with [_ | lines] <- String.split(bytes, "\n"),
         [_ | _] = chunks <- for("# plan " <> part <- lines, do: part),
         :ok <- revalidate(xml, bytes),
         {:ok, json} when byte_size(json) in 1..65_536 <- Base.decode64(Enum.join(chunks)),
         {:ok, plan} <- PFPlan.decode(json) do
      {:ok, %{sha256: digest(bytes), policy: plan}}
    else
      [] -> {:error, :no_snapshot}
      _ -> {:error, :stale_preview}
    end
  end

  defp read_source, do: NetworkConfig.read_only()

  defp ensure_directory do
    with result when result in [:ok, {:error, :eexist}] <- File.mkdir(@directory),
         {:ok, %{type: :directory, uid: 0, mode: mode}} <- File.lstat(@directory),
         true <- band(mode, 0o7777) == 0o700 do
      :ok
    else
      _ -> {:error, :storage}
    end
  end

  # Trusted private directory, serialized by the operator lock. Keep the
  # previous valid preview unchanged on parser, storage or checker failure.
  @doc false
  def publish(xml, directory, checker, plan \\ nil) do
    with {:ok, preview} <- build(xml, plan) do
      destination = Path.join(directory, "filter.preview")
      path = destination <> "." <> Base.url_encode64(:crypto.strong_rand_bytes(12))

      case File.open(path, [:raw, :binary, :write, :exclusive]) do
        {:ok, fd} ->
          try do
            written =
              with :ok <- File.chmod(path, 0o600),
                   :ok <- :file.write(fd, preview.content),
                   do: :file.sync(fd)

            closed = File.close(fd)

            with :ok <- written,
                 :ok <- closed,
                 :ok <- verify(path, checker),
                 :ok <- File.rename(path, destination) do
              {:ok,
               preview
               |> Map.delete(:content)
               |> Map.merge(%{syntax: "ok", sha256: digest(preview.content)})}
            else
              {:error, :syntax} -> {:error, :syntax}
              _ -> {:error, :storage}
            end
          after
            File.rm(path)
          end

        _ ->
          {:error, :storage}
      end
    end
  end

  defp verify(path, checker) do
    if checker.(path) == :ok, do: :ok, else: {:error, :syntax}
  catch
    _, _ -> {:error, :syntax}
  end

  defp syntax_check(path) do
    env = for {key, _} <- System.get_env(), do: {key, nil}

    case System.cmd("/bin/timeout", ["-k", "1", "5", "/sbin/pfctl", "-nf", path],
           cd: "/",
           env: env,
           stderr_to_stdout: true,
           into: %Limited{limit: 65_536}
         ) do
      {_, 0} -> :ok
      _ -> :error
    end
  end
end
