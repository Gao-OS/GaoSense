defmodule GaoSenseWeb.NtpTest do
  use ExUnit.Case, async: true

  alias GaoSenseWeb.Ntp
  @running %{name: "ntpd", status: :running, locked: false}

  defp worker(overrides) do
    owner = self()

    defaults = [
      enabled: fn -> true end,
      fetch: fn -> {:ok, %{services: [@running]}} end,
      command: fn ->
        send(owner, :post)
        :accepted
      end,
      refresh: fn -> send(owner, :refresh) end
    ]

    start_supervised!({Ntp, Keyword.merge(defaults, overrides)}, id: make_ref())
  end

  test "a disabled operation never polls or posts" do
    parent = self()
    pid = worker(enabled: fn -> false end, fetch: fn -> send(parent, :read) end)
    assert Ntp.restart(pid) == :disabled
    refute_received :read
    refute_received :post
  end

  test "the fresh snapshot must contain a single unlocked and running ntpd" do
    for rows <- [
          [],
          [@running, @running],
          [%{@running | locked: true}],
          [%{@running | status: :unknown}],
          [%{@running | status: :stopped}],
          [%{@running | name: "other"}],
          [Map.delete(@running, :locked)]
        ] do
      pid = worker(fetch: fn -> {:ok, %{services: rows}} end)
      assert Ntp.restart(pid) == :not_available
      refute_received :post
    end

    assert Ntp.restart(worker(fetch: fn -> {:error, :timeout} end)) == :not_available
    refute_received :post
  end

  test "two operators cannot trigger simultaneous requests" do
    pid = worker([])
    replies = for _ <- 1..4, do: Task.async(fn -> Ntp.restart(pid) end)
    assert Enum.frequencies(Task.await_many(replies)) == %{accepted: 1, cooldown: 3}
    assert_received :post
    assert_received :refresh
    refute_received :post
  end

  test "unknown outcomes and denial do not trigger retries" do
    for {result, expected} <- [{:forbidden, :denied}, {:unconfirmed, :unconfirmed}] do
      owner = self()

      pid =
        worker(
          command: fn ->
            send(owner, :post)
            {:error, result}
          end
        )

      assert Ntp.restart(pid) == expected
      assert_received :post
      assert_received :refresh
      assert Ntp.restart(pid) == :cooldown
      refute_received :post
    end
  end
end
