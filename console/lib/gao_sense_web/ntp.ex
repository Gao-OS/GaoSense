defmodule GaoSenseWeb.Ntp do
  @moduledoc """
  A single, explicitly enabled operation. Only an unlocked, running ntpd
  qualifies. Requests are serialized across browser sessions on one node.
  An accepted request does not establish that a daemon actually restarted.
  """
  use GenServer
  alias GaoSenseWeb.{Source, Poller}

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))

  def restart(server \\ __MODULE__), do: GenServer.call(server, :restart, 15_000)

  def eligible?(%{services: rows}) do
    case Enum.filter(rows, &(&1.name == "ntpd")) do
      [%{status: :running, locked: false}] -> true
      _ -> false
    end
  end

  def eligible?(_), do: false

  @impl true
  def init(opts) do
    {:ok,
     %{
       enabled: Keyword.get(opts, :enabled, &Source.restart_enabled?/0),
       fetch: Keyword.get(opts, :fetch, &Source.fetch/0),
       command: Keyword.get(opts, :command, &request/0),
       refresh: Keyword.get(opts, :refresh, &Poller.refresh/0),
       next: nil
     }}
  end

  @impl true
  def handle_call(:restart, {caller, _}, state) do
    cond do
      not state.enabled.() ->
        {:reply, :disabled, state}

      state.next && state.next > now() ->
        {:reply, :cooldown, state}

      true ->
        result = execute(state, caller)
        state.refresh.()
        {:reply, result, %{state | next: now() + 30_000}}
    end
  end

  defp execute(state, caller) do
    with {:ok, snapshot} <- state.fetch.(),
         true <- eligible?(snapshot) and Process.alive?(caller) and state.enabled.() do
      case state.command.() do
        :accepted -> :accepted
        {:error, key} when key in [:forbidden, :unauthorized, :invalid_config] -> :denied
        _ -> :unconfirmed
      end
    else
      _ -> :not_available
    end
  catch
    _, _ -> :unconfirmed
  end

  defp request do
    GaoSense.OPNsense.restart_ntp(
      base_url: System.fetch_env!("OPNSENSE_URL"),
      key: System.fetch_env!("OPNSENSE_ACTION_KEY"),
      secret: System.fetch_env!("OPNSENSE_ACTION_SECRET"),
      cacertfile: System.get_env("OPNSENSE_CA_FILE")
    )
  end

  defp now, do: System.monotonic_time(:millisecond)
end
