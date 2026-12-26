defmodule GaoSense.Configd.Services do
  @moduledoc """
  Discover known rc.d programs and report their status. Changes are available
  only from the one-shot operator command. Nothing reads a command line,
  filename or a permission from the daemon's writable snapshot.
  """
  import Bitwise, only: [band: 2]
  alias GaoSense.Configd.{ActionRegistry, Actions, Import, Limited}

  @directory "/usr/local/etc/rc.d/"
  @actions "/usr/local/opnsense/service/conf"

  def list do
    {:ok,
     for(
       {name, {rc, verbs}} <- Enum.sort(ActionRegistry.services()),
       installed?(@directory <> rc),
       do: %{name: name, operations: verbs}
     )}
  end

  defp installed?(path) do
    case File.lstat(path) do
      {:ok, %{type: :regular, uid: 0, mode: mode}} ->
        band(mode, 0o022) == 0 and band(mode, 0o100) != 0

      _ ->
        false
    end
  end

  def status(name, visibility) do
    with {:ok, program, "status"} <- resolve(name, "status") do
      case run(program, "status") do
        {:ok, 0, _} ->
          {:ok, %{name: name, status: :running}}

        {:ok, 1, output} ->
          state = if visibility == :full and output =~ "not running", do: :stopped, else: :unknown
          {:ok, %{name: name, status: state}}

        _ ->
          {:error, :unavailable}
      end
    end
  end

  defp resolve(name, verb) do
    with {rc, verbs} <- Map.get(ActionRegistry.services(), name),
         fixed when is_binary(fixed) <- Enum.find(verbs, &(&1 == verb)),
         true <- installed?(@directory <> rc) do
      {:ok, @directory <> rc, fixed}
    else
      _ -> {:error, :unavailable}
    end
  end

  # Executed directly by the root-only launcher in a fresh, non-distributed VM.
  # Resolve the original files independently of the web service and its group.
  def operator do
    name = System.get_env("GAOSENSE_SERVICE", "")
    verb = System.get_env("GAOSENSE_OPERATION", "")
    action = name <> "." <> verb

    result =
      with {:ok, program, fixed} <- resolve(name, verb),
           {:ok, definitions} <- Import.inventory(@actions),
           true <- authorized?(action, definitions[action]) do
        case run(program, fixed) do
          {:ok, 0, _} -> verify(program, fixed)
          _ -> :unconfirmed
        end
      else
        _ -> :denied
      end

    case result do
      :ok ->
        IO.puts("Verified #{action}")

      :denied ->
        IO.puts(:stderr, "Service or definition not approved")
        System.halt(64)

      :unconfirmed ->
        IO.puts(:stderr, "Service outcome unconfirmed. Check the service before retrying.")
        System.halt(1)
    end
  end

  @doc false
  def authorized?(action, definition) do
    match?(%{handler: :service}, ActionRegistry.lookup(action)) and
      Actions.mode(action, definition) == :local
  end

  # Never retry a mutation, even when the postcondition cannot be confirmed.
  defp verify(program, operation) do
    case run(program, "status") do
      {:ok, 0, _} when operation in ["start", "restart", "reload"] ->
        :ok

      {:ok, 1, output} when operation == "stop" ->
        if output =~ "not running", do: :ok, else: :unconfirmed

      _ ->
        :unconfirmed
    end
  end

  defp run(program, operation) do
    env = for {key, _} <- System.get_env(), key != "PATH", do: {key, nil}
    seconds = if operation == "status", do: "3", else: "30"

    # By default FreeBSD timeout(1) reaps and eventually kills the daemon
    # started by rc.d. For mutations only bound the foreground script.
    flags = if operation == "status", do: [], else: ["--foreground"]

    case System.cmd("/bin/timeout", flags ++ ["-k", "2", seconds, program, operation],
           cd: "/",
           env: [{"PATH", "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin"} | env],
           stderr_to_stdout: true,
           into: %Limited{limit: 65_536}
         ) do
      {output, rc} -> {:ok, rc, output}
    end
  catch
    _, _ -> :error
  end
end
