defmodule GaoSense.Configd.ProfileGroups do
  @moduledoc """
  Ordered deployment groups shared by the watchdog and the local console.
  The order is also the reverse of the order used for compensation.
  """

  @batches [
    ~w(unbound dnsmasq),
    ~w(unbound kea),
    ~w(kea6 radvd),
    ~w(unbound kea6 radvd)
  ]

  @singles ~w(unbound dnsmasq kea kea6 radvd)
  @templates @singles ++ Enum.map(@batches, &Enum.join(&1, ","))
  @dns_groups GaoSense.Configd.DNSPolicy.groups() ++ ["unbound-withdraw"]
  @reservations GaoSense.Configd.KeaReservations.groups()
  @web_trials @templates ++ @dns_groups ++ @reservations
  def web_only?(group), do: group in @dns_groups or group in @reservations
  def services("kea-reservations"), do: ["kea"]
  def services("kea6-reservations"), do: ["kea6"]
  def services(group) when group in @dns_groups, do: ["unbound"]
  def services(group), do: String.split(group, ",")
  def templates, do: @web_trials
  def template?(group), do: group in @web_trials

  def batches, do: @batches
  def batch?(names), do: names in @batches

  def bundle?([]), do: true
  def bundle?([name]), do: name in @singles
  def bundle?(names), do: batch?(names)

  # A crash can interrupt activation after Unbound and Kea6 but before
  # radvd. Accept that prefix for recovery only.
  def recoverable?(names) do
    names != [] and (bundle?(names) or names == ~w(unbound kea6))
  end

  def parse(["batch_preview" | names]) when names in @batches, do: {:ok, names, nil}

  def parse(["batch_deploy" | args]) when length(args) in 3..4 do
    case Enum.split(args, -1) do
      {names, [sha]} when names in @batches and byte_size(sha) == 64 -> {:ok, names, sha}
      _ -> :error
    end
  end

  def parse(_), do: :error
end
