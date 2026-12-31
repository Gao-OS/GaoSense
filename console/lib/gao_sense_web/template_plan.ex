defmodule GaoSenseWeb.TemplatePlan do
  @moduledoc "Session-local review of a timed deployment. Proofs and tickets never enter HTML."
  alias GaoSense.Configd.{DNSPolicy, KeaReservations, ProfileGroups}
  alias GaoSenseWeb.ServicePlan

  @derive {Inspect, only: [:group, :revision, :deadline]}
  defstruct [:group, :revision, :digest, :profiles, :proof, :ticket, :deadline, :ref]

  def decode(
        ["template_review", group],
        %{
          "sha256" => sha,
          "profiles" => rows,
          "review" => proof,
          "revision" => rev
        } = data
      )
      when map_size(data) == 4 and is_list(rows) and is_integer(rev) and rev >= 0 do
    with true <- ProfileGroups.template?(group) and token?(proof) and proof != sha,
         names = ProfileGroups.services(group),
         true <- length(rows) == length(names) do
      profiles =
        Enum.zip_with(names, rows, fn name, row ->
          true = map_size(row) == 3

          command =
            if group == "unbound-withdraw", do: [group], else: ["profile_preview", name]

          {:ok, %{allowed: true} = change} =
            ServicePlan.decode(command, Map.put(row, "sha256", sha))

          if name == "unbound" do
            mode = if DNSPolicy.action(group), do: group
            true = DNSPolicy.allowed?(change.previous, change.content, mode)
          end

          if name in ~w(kea kea6) do
            mode = if group == KeaReservations.group(name), do: group
            true = KeaReservations.allowed?(change.previous, change.content, mode, name)
          end

          {name, change}
        end)

      {:ok,
       %__MODULE__{
         group: group,
         revision: rev,
         digest: sha,
         profiles: profiles,
         proof: proof,
         deadline: now() + 60_000,
         ref: make_ref()
       }}
    else
      _ -> {:error, :unknown}
    end
  rescue
    _ -> {:error, :unknown}
  end

  def decode(
        ["template_apply", _, _, _],
        %{"id" => ticket, "remaining_ms" => ms, "revision" => rev} = data
      )
      when map_size(data) == 3 and is_binary(ticket) and ms in 1..60_000 and is_integer(rev) and
             rev >= 0 do
    if Regex.match?(~r/\A[0-9a-f]{48}\z/, ticket),
      do: {:ok, %{id: ticket, remaining_ms: ms, revision: rev}},
      else: {:error, :unknown}
  end

  def decode(_, _), do: {:error, :unknown}

  def started(%__MODULE__{revision: rev} = plan, %{revision: rev, id: ticket, remaining_ms: ms}),
    do: {:ok, %{plan | deadline: now() + ms, ref: make_ref(), proof: nil, ticket: ticket}}

  def started(_, _), do: :error

  def command("template_review", group, nil) do
    if ProfileGroups.template?(group), do: {:ok, ["template_review", group]}, else: :error
  end

  def command("template_apply", group, %__MODULE__{group: group, proof: proof} = plan)
      when is_binary(proof) do
    if remaining(plan) > 0, do: {:ok, ["template_apply", group, plan.digest, proof]}, else: :error
  end

  def command(op, group, %__MODULE__{group: group, ticket: id} = plan)
      when op in ~w(confirm cancel) and is_binary(id) do
    if remaining(plan) > 0, do: {:ok, [op, id]}, else: :error
  end

  def command(_, _, _), do: :error

  def running?(%__MODULE__{ticket: id}) when is_binary(id), do: true
  def running?(_), do: false

  def remaining(plan), do: max(0, plan.deadline - now())
  defp now, do: System.monotonic_time(:millisecond)
  defp token?(s), do: is_binary(s) and Regex.match?(~r/\A[0-9a-f]{64}\z/, s)
end
