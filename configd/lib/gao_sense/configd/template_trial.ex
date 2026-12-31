defmodule GaoSense.Configd.TemplateTrial do
  @moduledoc """
  Time-limited deployment of the compiled service templates. The existing
  profile stack holds the undo bytes until confirmation. The gateway owns
  the timer and stores only the group and hashes in its journal.
  """
  alias GaoSense.Configd.{
    Actions,
    DNSPolicy,
    Import,
    KeaReservations,
    LiveCommand,
    NetworkConfig,
    PrivateFiles,
    ProfileDeploy,
    ProfileGroups,
    ProfileStore
  }

  import GaoSense.Configd.PFPreviewCLI, only: [digest: 1]

  @contracts %{
    "unbound" => ~w(unbound.restart),
    "dnsmasq" => ~w(dnsmasq.restart),
    "kea" => ~w(kea.start kea.restart),
    "kea6" => ~w(kea.start kea.restart),
    "radvd" => ~w(radvd.start radvd.restart radvd.configure)
  }

  @invalid {:error, :invalid_parameters}
  @withdraw "unbound-withdraw"
  @blocks DNSPolicy.groups()
  @reservations KeaReservations.groups()
  @empty digest("")

  def prepare(%{profiles: %{live: _}, audit: audit} = s, group)
      when not is_nil(audit) and byte_size(group) in 1..32 do
    names = ProfileGroups.services(group)

    with true <-
           ProfileGroups.bundle?(names) and
             (not ProfileGroups.web_only?(group) or s.origin == :web),
         {:ok, catalog} <- catalog(s, names, group),
         {:ok, xml} <- NetworkConfig.snapshot(s.source),
         {:ok, plans} <- plans(s.profiles, names, group, xml),
         {:ok, ^xml} <- NetworkConfig.snapshot(s.source),
         {:ok, ^catalog} <- catalog(s, names, group) do
      refs = for p <- plans, do: [p.sub.name, digest(p.old), digest(p.new)]
      revision = s.record.revision

      op = %{
        "action" => "template",
        "profiles" => refs,
        "before" => digest(xml),
        "catalog" => catalog
      }

      op =
        cond do
          group == @withdraw -> Map.put(op, "retained_draft", digest(hd(plans).retained_draft))
          group in @blocks -> Map.put(op, "blocklist", group)
          group in @reservations -> Map.put(op, "reservations", true)
          true -> op
        end

      sha = hash({:template_v1, revision, op, Enum.map(plans, & &1.review)})
      profiles = for p <- plans, do: %{service: p.sub.name, previous: p.old, content: p.new}
      preview = %{sha256: sha, revision: revision, profiles: profiles}
      {:ok, Map.put(op, "address", sha), plans, preview}
    else
      false -> @invalid
      {:error, _} = error -> error
      _ -> {:error, :stale_preview}
    end
  catch
    _, _ -> {:error, :unavailable}
  end

  def prepare(_, _), do: {:error, :denied}

  defp plans(store, ["unbound"], @withdraw, xml), do: ProfileDeploy.withdraw_unbound(store, xml)

  defp plans(store, ["unbound"], mode, xml) when mode in @blocks,
    do: ProfileDeploy.blocklist_prepare(store, xml, mode)

  defp plans(store, [name], group, xml) when group in @reservations,
    do: ProfileDeploy.reservations_prepare(store, xml, name)

  defp plans(store, names, _, xml), do: ProfileDeploy.bundle_prepare(store, names, xml, xml)

  def reviewed(s, group, sha) do
    case prepare(s, group) do
      {:ok, %{"address" => ^sha} = op, plans, _} -> {:ok, op, plans}
      {:ok, _, _, _} -> {:error, :stale_preview}
      error -> error
    end
  end

  # The preview digest is public to an operator. A separate proof is issued
  # only to this LiveView, expires in memory and never enters the journal.
  def review(s, group) do
    with {:ok, marker} <- grant(s, group),
         {:ok, _, _, preview} <- prepare(s, group),
         {:ok, ^marker} <- grant(s, group) do
      token = Base.encode16(:crypto.strong_rand_bytes(32), case: :lower)
      proof = {group, preview.sha256, digest(token), preview.revision, marker, now() + 60_000}
      {:ok, Map.put(preview, :review, token), proof}
    else
      {:error, _} = error -> error
      _ -> {:error, :denied}
    end
  end

  def authorize(s, proof, group, sha, token) do
    with {^group, ^sha, expected, rev, marker, deadline} <- proof,
         true <- rev == s.record.revision and now() < deadline,
         true <- is_binary(token) and :crypto.hash_equals(expected, digest(token)),
         {:ok, ^marker} <- grant(s, group) do
      {:ok, Integer.to_string(rev), marker}
    else
      _ -> {:error, :stale_preview}
    end
  end

  defp now, do: System.monotonic_time(:millisecond)

  # A normal template grant cannot withdraw DNS. Both boot-local grants
  # must still identify the files observed at review time.
  defp grant(s, @withdraw) do
    with {:ok, template} <- grant(s, "unbound"),
         {:ok, remove} <- marker(s, "enable-dns-withdraw", "dns-withdraw-v1\n") do
      {:ok, {template, remove}}
    end
  end

  defp grant(s, mode) when mode in @blocks do
    with {:ok, template} <- grant(s, "unbound"),
         {:ok, blocklist} <- marker(s, "enable-dns-blocklist", "dns-blocklist-v1\n") do
      {:ok, {template, blocklist}}
    end
  end

  defp grant(s, group) when group in @reservations do
    with {:ok, template} <- marker(s, "enable-template-web", "template-web-v1\n"),
         {:ok, reservations} <- marker(s, "enable-" <> group, group <> "-v1\n") do
      {:ok, {template, reservations}}
    end
  end

  defp grant(s, _), do: marker(s, "enable-template-web", "template-web-v1\n")

  defp marker(%{path: journal, profiles: %{uid: uid}}, name, expected) do
    dir = Path.dirname(journal)
    path = Path.join(dir, name)

    with {:ok, %{type: :directory, uid: ^uid, mode: mode}} <- File.lstat(dir),
         0o700 <- Bitwise.band(mode, 0o7777),
         {:ok, %{inode: inode, ctime: ctime}} <- File.lstat(path),
         {:ok, ^expected} <- PrivateFiles.read(path, uid, 32),
         {:ok, %{inode: ^inode, ctime: ^ctime}} <- File.lstat(path) do
      {:ok, {inode, ctime}}
    else
      _ -> {:error, :denied}
    end
  end

  defp marker(_, _, _), do: {:error, :denied}

  defp permitted?(%{template_grant: nil, record: %{pending: op}}),
    do: not ProfileGroups.web_only?(group(op))

  defp permitted?(s), do: grant(s, group(s.record.pending)) == {:ok, s.template_grant}

  defp hash(term), do: digest(:erlang.term_to_binary(term, [:deterministic]))
  defp sha?(value), do: is_binary(value) and Regex.match?(~r/\A[a-f0-9]{64}\z/, value)

  def validate(%{"publishing" => true} = op),
    do: validate(Map.delete(op, "publishing"))

  def validate(%{"reservations" => true, "profiles" => [[name, old, _]]} = op)
      when name in ~w(kea kea6) and old != @empty and map_size(op) == 6 do
    validate(Map.delete(op, "reservations"))
  end

  def validate(%{"blocklist" => mode, "profiles" => [["unbound", old, _]]} = op)
      when mode in @blocks and old != @empty and map_size(op) == 6 do
    validate(Map.delete(op, "blocklist"))
  end

  def validate(
        %{
          "action" => "template",
          "profiles" => [["unbound", old, @empty]],
          "before" => before,
          "catalog" => catalog,
          "address" => address,
          "retained_draft" => retained
        } = op
      )
      when map_size(op) == 6 do
    if old != @empty and retained != @empty and
         Enum.all?([old, retained, before, catalog, address], &sha?/1),
       do: :ok,
       else: @invalid
  end

  def validate(
        %{
          "action" => "template",
          "profiles" => refs,
          "before" => before,
          "catalog" => catalog,
          "address" => address
        } = op
      )
      when map_size(op) == 5 and is_list(refs) and length(refs) in 1..3 do
    with true <- Enum.all?([before, catalog, address], &sha?/1),
         true <-
           Enum.all?(refs, fn
             [_, old, new] -> old != new and new != @empty and sha?(old) and sha?(new)
             _ -> false
           end),
         true <- ProfileGroups.bundle?(names(op)) do
      :ok
    else
      _ -> @invalid
    end
  end

  def validate(_), do: @invalid

  defp names(op), do: Enum.map(op["profiles"], &hd/1)
  defp group(%{"retained_draft" => _}), do: @withdraw
  defp group(%{"reservations" => true} = op), do: KeaReservations.group(hd(names(op)))
  defp group(%{"blocklist" => mode}), do: mode
  defp group(op), do: Enum.join(names(op), ",")
  def target(%{"retained_draft" => _}), do: "unbound.withdraw"
  def target(%{"reservations" => true} = op), do: hd(names(op)) <> ".reservations"
  def target(%{"blocklist" => mode}), do: DNSPolicy.action(mode)
  def target(op), do: Enum.join(names(op), ".")

  defp catalog(s, names, group) do
    required = names |> Enum.flat_map(&Map.fetch!(@contracts, &1)) |> Enum.uniq()

    required =
      cond do
        group == @withdraw -> ["dns.reload" | required]
        group in @blocks -> [DNSPolicy.action(group) | required]
        true -> required
      end

    with {:ok, defs} <- Import.inventory(s.directory),
         :partial <- Actions.mode("template.reload", defs["template.reload"]),
         true <-
           Enum.all?(required, fn
             action
             when action in ~w(radvd.configure dns.reload unbound.dnsbl unbound.dnsblquick) ->
               Actions.mode(action, defs[action]) == :local

             action ->
               LiveCommand.authorized?(action, defs)
           end) do
      {:ok, hash(Map.take(defs, ["template.reload" | required]))}
    else
      _ -> {:error, :denied}
    end
  end

  defp current?(s, op) do
    with true <- permitted?(s),
         {:ok, xml} <- NetworkConfig.snapshot(s.source),
         true <- digest(xml) == op["before"],
         {:ok, drafts} <- ProfileStore.candidates(s.profiles, names(op), xml) do
      expected =
        if group(op) == @withdraw,
          do: [op["retained_draft"]],
          else: Enum.map(op["profiles"], &List.last/1)

      catalog(s, names(op), group(op)) == {:ok, op["catalog"]} and
        Enum.map(drafts, &digest(&1.content)) == expected
    else
      _ -> false
    end
  end

  def stage(s, plans, valid) do
    op = s.record.pending

    authorized = fn -> valid.() and permitted?(s) end

    with true <- current?(s, op) and valid.(),
         :ok <- ProfileDeploy.bundle_stage(s.profiles, plans, authorized),
         true <- current?(s, op) and valid.() do
      :ok
    else
      _ -> {:error, :unconfirmed}
    end
  catch
    _, _ -> {:error, :unconfirmed}
  end

  # Do not hold the native XML lock while probing daemons or reloading.
  def ready?(s) do
    op = s.record.pending

    with {:ok, xml} <- NetworkConfig.snapshot(s.source),
         true <- digest(xml) == op["before"],
         true <- current?(s, op) do
      if group(op) == @withdraw,
        do: ProfileDeploy.withdrawn?(s.profiles, op["profiles"], xml),
        else: ProfileDeploy.bundle_check(s.profiles, op["profiles"], xml)
    else
      _ -> false
    end
  catch
    _, _ -> false
  end

  def publish(s, valid) do
    op = s.record.pending

    NetworkConfig.while_current(s.source, op["before"], fn held ->
      ProfileDeploy.template_finalize(s.profiles, op["profiles"], fn ->
        current?(s, op) and held.() and valid.()
      end)
    end)
  catch
    _, _ -> {:error, :unconfirmed}
  end
end
