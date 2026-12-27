defmodule GaoSense.Configd.ProfileStoreTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.{ChangeAudit, PrivateFiles, ProfileStore}
  @moduletag :tmp_dir
  @xml "<opnsense><system><hostname>lab</hostname></system></opnsense>"
  @first ~s({"domain":"edge.example.test","address":"192.0.2.8","ttl":"300"})
  @second ~s({"domain":"next.example.test","address":"192.0.2.9","ttl":"360"})
  setup %{tmp_dir: dir} do
    uid = File.stat!(dir).uid

    check = fn "unbound", path ->
      assert {:ok, body} = PrivateFiles.read(path, uid, 4096)
      assert body =~ "local-data:"
      send(self(), :checked)
      :ok
    end

    %{
      store: %{
        dir: Path.join(dir, "service"),
        uid: uid,
        check: check,
        read: fn -> {:ok, @xml} end
      },
      audit: %{dir: Path.join(dir, "log"), uid: uid},
      current: Path.join(dir, "service/unbound/current.conf")
    }
  end

  defp plan(ctx, data),
    do: ProfileStore.request(ctx.store, ["profile_plan", "unbound", data], ctx.audit, :web)

  defp publish(ctx, data, hash),
    do:
      ProfileStore.request(ctx.store, ["profile_publish", "unbound", hash, data], ctx.audit, :web)

  test "plan and publish check native syntax, live XML and predecessor, preserving history",
       ctx do
    assert {:ok, %{validated: true, sha256: sha, content: body}} = plan(ctx, @first)
    assert_received :checked
    refute File.exists?(ctx.current)
    assert {:ok, %{sha256: other}} = plan(ctx, @second)
    assert {:error, :stale_preview} = publish(ctx, @second, sha)
    assert {:ok, %{sha256: ^sha}} = publish(ctx, @first, sha)
    assert_received :checked
    assert_received :checked
    assert {:ok, ^body} = PrivateFiles.read(ctx.current, ctx.store.uid, 4096)
    assert {:error, :stale_preview} = publish(ctx, @second, other)
    assert {:ok, %{sha256: next}} = plan(ctx, @second)
    assert {:ok, _} = publish(ctx, @second, next)
    assert File.read!(ctx.current) =~ "next.example.test"
    assert File.read!(Path.join(Path.dirname(ctx.current), "revision-1.conf")) == body

    assert {:ok,
            [
              %{"seq" => 4, "action" => "profile.publish", "outcome" => "ok", "origin" => "web"}
              | _
            ] = rows} = ChangeAudit.list(ctx.audit)

    refute JSON.encode!(rows) =~ "example.test"
    refute JSON.encode!(rows) =~ sha
  end

  test "changed XML, failed syntax checks and swapped files cannot publish", ctx do
    assert {:ok, %{sha256: sha}} = plan(ctx, @first)
    changed = put_in(ctx.store.read, fn -> {:ok, @xml <> "\n"} end)
    assert {:error, :stale_preview} = publish(changed, @first, sha)
    failed = put_in(ctx.store.check, fn _, _ -> {:error, :validation_failed} end)
    assert {:error, :validation_failed} = publish(failed, @first, sha)
    swap = put_in(ctx.store.check, fn _, file -> File.write!(file, "different bytes") end)
    assert {:error, :stale_preview} = publish(swap, @first, sha)
    assert {:ok, []} = ChangeAudit.list(ctx.audit)
    assert File.ls!(Path.dirname(ctx.current)) == []
    File.ln_s!("/etc/hosts", ctx.current)
    assert {:error, :storage} = publish(ctx, @first, sha)
    assert File.read_link!(ctx.current) == "/etc/hosts"
  end

  defp save(ctx, data) do
    {:ok, %{sha256: digest}} = plan(ctx, data)
    assert {:ok, _} = publish(ctx, data, digest)
  end

  defp history(ctx, [op | args]),
    do: ProfileStore.request(ctx.store, [op, "unbound" | args], ctx.audit, :web)

  test "restore binds the exact revision, XML, current profile and its validated source", ctx do
    assert {:ok, %{revisions: [], current: "", params: nil}} = history(ctx, ["profile_history"])
    save(ctx, @first)
    original = File.read!(ctx.current)
    save(ctx, @second)
    current = File.read!(ctx.current)

    assert {:ok, %{revisions: [%{id: "1"}], params: params, deployable: false}} =
             history(ctx, ["profile_history"])

    assert params == JSON.decode!(@second)

    assert {:ok, %{content: ^original, current: ^current, restorable: true, sha256: sha}} =
             history(ctx, ~w(profile_compare 1))

    changed = put_in(ctx.store.read, fn -> {:ok, @xml <> "\n"} end)
    assert {:error, :stale_preview} = history(changed, ["profile_restore", "1", sha])
    failed = put_in(ctx.store.check, fn _, _ -> {:error, :validation_failed} end)
    assert {:error, :validation_failed} = history(failed, ["profile_restore", "1", sha])
    assert File.read!(ctx.current) == current
    assert {:ok, %{sha256: ^sha}} = history(ctx, ["profile_restore", "1", sha])
    assert File.read!(ctx.current) == original
    assert {:error, :stale_preview} = history(ctx, ["profile_restore", "1", sha])
    assert {:ok, %{content: ^current, restorable: true}} = history(ctx, ~w(profile_compare 2))

    assert {:ok, [%{"action" => "profile.restore", "outcome" => "ok"} | _]} =
             ChangeAudit.list(ctx.audit)
  end

  test "legacy files remain readable but do not grant permission to replay raw text", ctx do
    assert {:ok, _} = plan(ctx, @first)
    :ok = PrivateFiles.replace(ctx.current, "legacy\n")
    save(ctx, @first)

    assert {:ok, %{content: "legacy\n", restorable: false, sha256: sha}} =
             history(ctx, ~w(profile_compare 1))

    assert {:error, :unavailable} = history(ctx, ["profile_restore", "1", sha])

    for bad <- ["0", "-1", "01", "../1", "1\n"] do
      assert {:error, :invalid_parameters} = history(ctx, ["profile_compare", bad])
    end

    file = Path.join(Path.dirname(ctx.current), "revision-1.conf")
    File.rm!(file)
    File.ln_s!(ctx.current, file)
    assert {:error, :storage} = history(ctx, ~w(profile_compare 1))
  end

  test "sources follow the 16 newest snapshots, including a restore of the oldest", ctx do
    for i <- 1..19, do: save(ctx, String.replace(@first, "edge", "edge#{i}"))
    assert {:ok, %{revisions: rows}} = history(ctx, ["profile_history"])
    assert Enum.map(rows, & &1.id) == Enum.map(18..3//-1, &Integer.to_string/1)
    assert {:ok, %{sha256: sha}} = history(ctx, ~w(profile_compare 3))
    assert {:ok, _} = history(ctx, ["profile_restore", "3", sha])
    assert File.read!(ctx.current) =~ "edge3."
    assert length(Path.wildcard(Path.join(Path.dirname(ctx.current), "source-*.json"))) == 17
  end

  test "fixed native parsers and bounded input", ctx do
    for {service, command} <- [
          {"unbound", {"/usr/local/sbin/unbound-checkconf", ["/private"]}},
          {"dnsmasq", {"/usr/local/sbin/dnsmasq", ["--test", "--conf-file=/private"]}},
          {"kea", {"/usr/local/sbin/kea-dhcp4", ["-t", "/private"]}}
        ] do
      assert ProfileStore.command(service, "/private") == command
    end

    assert {:error, :invalid_parameters} = plan(ctx, String.duplicate("a", 4097))

    assert {:error, :invalid_parameters} =
             ProfileStore.request(
               ctx.store,
               ["profile_plan", "../unbound", @first],
               ctx.audit,
               :web
             )

    refute_received :checked
  end
end
