defmodule Mix.Tasks.Gaosense.Rehearse do
  use Mix.Task

  alias GaoSense.{Checkpoint, Lab, Trial}

  @shortdoc "Exercise timeout and restart recovery without touching the network"
  @requirements ["app.start"]

  @impl true
  def run([]) do
    suffix = Base.url_encode64(:crypto.strong_rand_bytes(12))
    dir = Path.join(System.tmp_dir!(), "gaosense-" <> suffix)
    File.mkdir!(dir)

    try do
      File.chmod!(dir, 0o700)
      path = Path.join(dir, "lab.checkpoint")
      :ok = Checkpoint.create(path, Lab.config())
      exercise(path)
    after
      File.rm_rf!(dir)
    end
  end

  def run(_), do: Mix.raise("Usage: mix gaosense.rehearse")

  defp exercise(path) do
    initial = Lab.config()
    next = %{initial | management_port: 8443}
    {:ok, supervisor} = Supervisor.start_link([{Trial, path: path}], strategy: :one_for_one)

    try do
      [{Trial, pid, _, _}] = Supervisor.which_children(supervisor)
      {:ok, _} = Trial.stage(pid, 0, next, 100)
      Process.sleep(150)
      %{pending?: false, revision: 0, effective: ^initial} = Trial.status(pid)
      Mix.shell().info("Timeout restored revision 0 (TCP 443)")

      {:ok, ticket} = Trial.stage(pid, 0, next, 10_000)
      {:ok, 1} = Trial.confirm(pid, ticket)
      Mix.shell().info("Confirmed revision 1 (TCP 8443)")

      {:ok, _} = Trial.stage(pid, 1, initial, 10_000)
      :ok = Supervisor.terminate_child(supervisor, Trial)
      {:ok, restarted} = Supervisor.restart_child(supervisor, Trial)
      %{pending?: false, revision: 1, effective: ^next} = Trial.status(restarted)
      Mix.shell().info("Restart discarded the pending edit and recovered revision 1")
      Mix.shell().info("Simulation complete. No network changes were made.")
    after
      Supervisor.stop(supervisor)
    end
  end
end
