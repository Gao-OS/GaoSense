defmodule GaoSenseWeb.EditTrialTest do
  use ExUnit.Case, async: false
  alias GaoSenseWeb.{EditClient, EditTrial, NetworkPanel, Source}

  @login String.duplicate("a", 28)
  @secret String.duplicate("s", 28)
  @ticket String.duplicate("e", 48)
  @digest String.duplicate("4", 64)
  @trial {:ok, %{revision: "7", id: @ticket, remaining_ms: 50_000}}

  setup do
    env = Application.get_all_env(:gao_sense_web)
    before = System.get_env("GAOSENSE_CONSOLE_PASSWORD")

    on_exit(fn ->
      for key <- [:mode, :web_edits, :use_configd],
          do: Application.put_env(:gao_sense_web, key, env[key])

      if before,
        do: System.put_env("GAOSENSE_CONSOLE_PASSWORD", before),
        else: System.delete_env("GAOSENSE_CONSOLE_PASSWORD")
    end)

    System.put_env("GAOSENSE_CONSOLE_PASSWORD", @login)
    Application.put_env(:gao_sense_web, :mode, :local)
    Application.put_env(:gao_sense_web, :use_configd, true)
    Application.put_env(:gao_sense_web, :web_edits, true)
    {:ok, panel} = NetworkPanel.mount(%Phoenix.LiveView.Socket{})

    panel = %{
      panel
      | assigns: Map.put(panel.assigns, :myself, %Phoenix.LiveComponent.CID{cid: 1})
    }

    {:ok, sample} = Source.fetch(:demo)

    compat = %{
      config: %{interfaces: [%{id: "lan", device: "igb0", enabled: true}]},
      actions: [%{support: "local", name: "interface.reconfigure"}],
      imported_at: 1
    }

    state = %{mode: :local, snapshot: Map.put(sample, :compat, compat), error: nil, active: true}
    {:ok, panel} = NetworkPanel.update(state, panel)
    %{panel: panel, state: state}
  end

  defp render(p) do
    p.assigns
    |> Map.put(:__changed__, nil)
    |> NetworkPanel.render()
    |> Phoenix.HTML.Safe.to_iodata()
    |> IO.iodata_to_binary()
  end

  defp event(p, verb, data) do
    {:noreply, next} = NetworkPanel.handle_event(verb, data, p)
    next
  end

  defp decision(p, action, opts \\ %{}) do
    event(
      p,
      "approve",
      Map.merge(
        %{"nonce" => p.assigns.gate.nonce, "decision" => action, "_operator_password" => @secret},
        opts
      )
    )
  end

  defp reply(p, value) do
    assert p.assigns.gate.working
    {:noreply, next} = NetworkPanel.handle_async(:approval, {:ok, value}, p)
    next
  end

  defp ready(p), do: p |> decision("status") |> reply({:ok, %{revision: "7", durable: true}})
  defp section(p, name), do: event(p, "section", %{"section" => name})
  defp submit(p, fields), do: event(p, "submit", %{"fields" => fields})

  test "edits are opt-in, delegated, authenticated and rechecked on every submission", %{panel: p} do
    assert render(p) =~ "Check gateway status"

    for invalid <- [@login, "", String.duplicate("s", 129), @secret <> "\n", %{}] do
      next = decision(p, "status", %{"_operator_password" => invalid})
      refute next.assigns.gate.working
      refute next.assigns.gate.nonce == p.assigns.gate.nonce
      refute render(next) =~ @secret
    end

    for {name, value} <- [web_edits: false, use_configd: false, mode: :gateway, mode: :demo] do
      old = Application.get_env(:gao_sense_web, name)
      Application.put_env(:gao_sense_web, name, value)
      refute Source.edits?()
      refute decision(p, "status").assigns.gate.working
      Application.put_env(:gao_sense_web, name, old)
    end
  end

  test "only this viewer may close the reviewed trial even when interface polling updates", %{
    panel: p,
    state: state
  } do
    s = ready(p)
    refute decision(s, "persist").assigns.gate.working
    reviewed = submit(s, %{"revision" => "20", "address" => "192.0.2.9/24"})
    assert reviewed.assigns.command == "gaosense-gateway persist 7 address-set igb0 192.0.2.9/24"
    refute decision(reviewed, "persist", %{"nonce" => s.assigns.gate.nonce}).assigns.gate.working
    working = decision(reviewed, "persist", %{"operation" => "route-delete"})
    assert decision(working, "persist") == working
    pending = reply(working, @trial)
    assert render(pending) =~ "Confirm change"
    refute render(pending) =~ @ticket
    refute inspect(pending.assigns.gate) =~ @ticket
    refute render(pending) =~ @secret
    refute decision(s, "confirm", %{"id" => @ticket}).assigns.gate.working

    changed =
      put_in(state.snapshot.interfaces, [
        %{name: "igb0", status: :running, description: "192.0.2.9"}
      ])

    {:ok, pending} = NetworkPanel.update(changed, pending)
    assert pending.assigns.gate.ticket == @ticket
    rejected = pending |> decision("confirm") |> reply({:error, :denied})
    assert rejected.assigns.gate.ticket == @ticket
    confirmed = rejected |> decision("confirm") |> reply(:ok)
    refute confirmed.assigns.gate.ticket
    assert render(confirmed) =~ "Change confirmed"
    refute decision(confirmed, "cancel").assigns.gate.working
  end

  test "stale data permits only rollback and expiration discards ownership", %{
    panel: p,
    state: state
  } do
    review = p |> ready() |> section("trial") |> submit(%{})
    assert review.assigns.command == "gaosense-gateway restore 7"
    pending = review |> decision("restore") |> reply(@trial)
    {:ok, stale} = NetworkPanel.update(%{state | error: :unavailable}, pending)
    refute decision(stale, "confirm").assigns.gate.working
    refute render(stale) =~ "Confirm change"
    assert render(stale |> decision("cancel") |> reply(:ok)) =~ "Trial cancelled"
    {:ok, expired} = NetworkPanel.update(%{expired: pending.assigns.gate.deadline}, pending)
    refute expired.assigns.gate.ticket
    refute decision(expired, "confirm").assigns.gate.working
  end

  test "PF digest comes from the watchdog, binds a reviewed draft and is invalidated on edit", %{
    panel: p
  } do
    review =
      p |> ready() |> section("policy") |> submit(%{"port" => "23"}) |> event("review", %{})

    assert review.assigns.review
    refute decision(review, "firewall", %{"sha256" => @digest}).assigns.gate.working
    compiled = review |> decision("plan") |> reply({:ok, @digest})
    assert render(compiled) =~ @digest
    changed = event(compiled, "change", %{"fields" => %{"port" => "443"}})
    refute changed.assigns.gate.digest
    refute decision(changed, "firewall").assigns.gate.working
    trial = decision(compiled, "firewall")
    assert reply(trial, @trial).assigns.gate.ticket == @ticket
    failed = reply(trial, {:error, :stale})
    refute failed.assigns.gate.revision
    assert render(failed) =~ "Configuration changed"
    assert render(reply(trial, {:error, "private gateway output"})) =~ "Outcome unknown"
    refute render(reply(trial, {:error, "private gateway output"})) =~ "private gateway output"
  end

  test "one framed request with strict reply validation and no retry after lost acknowledgement" do
    opts = [:binary, active: false, packet: 4, ip: {127, 0, 0, 1}]
    {:ok, listener} = :gen_tcp.listen(0, opts)
    {:ok, port} = :inet.port(listener)

    for {result, expected} <- [
          {[1, "ok", %{id: @ticket, remaining_ms: 50_000, revision: 7}], @trial},
          {[1, "ok", %{id: "malformed", remaining_ms: 50_000, revision: 7}], {:error, :unknown}},
          {[1, "error", "denied"], {:error, :denied}},
          {nil, {:error, :unknown}}
        ] do
      args = ["restore", "7"]

      server =
        Task.async(fn ->
          {:ok, peer} = :gen_tcp.accept(listener, 1500)
          {:ok, packet} = :gen_tcp.recv(peer, 0, 1500)
          assert [1, @secret, ^args] = JSON.decode!(packet)
          if result, do: :ok = :gen_tcp.send(peer, JSON.encode!(result))
          :gen_tcp.close(peer)
        end)

      {:ok, client} = :gen_tcp.connect({127, 0, 0, 1}, port, opts, 1500)
      assert EditClient.exchange(client, @secret, args) == expected
      :gen_tcp.close(client)
      Task.await(server)
    end

    :gen_tcp.close(listener)
    assert EditTrial.finish(EditTrial.new(), {:error, :unknown}).feedback
  end
end
