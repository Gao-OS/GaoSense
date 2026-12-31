defmodule GaoSense.Configd.PFAliasStoreTest do
  use ExUnit.Case, async: true
  alias GaoSense.AliasCatalog
  alias GaoSense.Configd.{EditControl, PFAliasStore, PFCheckpoint, PrivateFiles}

  @moduletag :tmp_dir
  @row %{"name" => "Web", "type" => "port", "values" => ["443"]}
  @json JSON.encode!([@row])

  setup %{tmp_dir: dir} do
    File.chmod!(dir, 0o700)
    store = %{dir: dir, uid: File.stat!(dir).uid}
    assert {:ok, %{"revision" => 0, "aliases" => [], "sha256" => key}} = PFAliasStore.read(store)
    %{store: store, key: key, path: Path.join(dir, "aliases.json")}
  end

  test "a version-bound set is independent of policy history, survives a clear and rejects ABA",
       %{store: store, key: key, path: file} do
    assert {:ok, %{"revision" => 1, "sha256" => next} = initial} =
             PFAliasStore.save(store, key, @json)

    assert {:ok, ^initial} = PFAliasStore.read(store)
    assert AliasCatalog.valid?(initial)
    assert Bitwise.band(File.stat!(file).mode, 0o7777) == 0o600
    assert {:ok, []} = PFCheckpoint.history(store, nil)
    assert {:error, :unchanged} = PFAliasStore.save(store, next, @json)
    assert {:ok, %{"revision" => 2, "sha256" => empty}} = PFAliasStore.save(store, next, "[]")
    assert empty != key
    assert {:error, :stale_revision} = PFAliasStore.save(store, key, @json)
    assert {:ok, %{"revision" => 3}} = PFAliasStore.save(store, empty, @json)
    assert {:error, :stale_revision} = PFAliasStore.save(store, next, "[]")
    assert ["aliases.json"] = File.ls!(store.dir)
  end

  defp during_stage(change) do
    fn dir, bytes, publish ->
      PrivateFiles.temporary(dir, bytes, fn temp ->
        change.(temp)
        publish.(temp)
      end)
    end
  end

  test "a restore during the first save or an update keeps the restored revision",
       %{store: store, key: key, path: file} do
    # The restored aliases can even match the old contents.
    Enum.reduce([3, 5], key, fn revision, expected ->
      {:ok, restored} = AliasCatalog.snapshot(revision, [])
      stage = during_stage(fn _ -> :ok = PrivateFiles.replace(file, JSON.encode!(restored)) end)
      assert {:error, :stale_revision} = PFAliasStore.save(store, expected, @json, stage)
      assert {:ok, ^restored} = PFAliasStore.read(store)
      assert ["aliases.json"] = File.ls!(store.dir)
      restored["sha256"]
    end)
  end

  test "damaged staged bytes or changed file permissions stop publication",
       %{store: store, key: key, path: file} do
    assert {:ok, %{"sha256" => next}} = PFAliasStore.save(store, key, @json)
    bytes = File.read!(file)

    for change <- [fn tmp -> File.write!(tmp, "{}") end, fn _ -> File.chmod!(file, 0o640) end] do
      assert {:error, :storage} = PFAliasStore.save(store, next, "[]", during_stage(change))
      assert File.read!(file) == bytes
      assert ["aliases.json"] = File.ls!(store.dir)
    end
  end

  test "bad JSON, duplicate keys, ambiguous names, unsupported types and oversized sets cannot publish",
       %{store: store, key: key} do
    for json <- [
          "[] garbage",
          ~s([{"name":"Web","name":"Other","type":"port","values":["443"]}]),
          JSON.encode!(%{"aliases" => [@row]}),
          JSON.encode!([@row, @row]),
          JSON.encode!([%{@row | "name" => "lanip"}]),
          JSON.encode!([%{@row | "type" => "url"}]),
          JSON.encode!([%{@row | "type" => "network", "values" => ["2001:db8::1/64"]}]),
          JSON.encode!([%{@row | "values" => ["22", "22"]}]),
          JSON.encode!(for n <- 1..65, do: %{@row | "name" => "Alias#{n}"})
        ] do
      assert {:error, _} = PFAliasStore.save(store, key, json)
    end

    assert [] = File.ls!(store.dir)
  end

  test "unsafe or corrupt libraries block replacement without blocking PF recovery",
       %{store: store, key: key, path: file} do
    assert {:ok, _} = PFAliasStore.save(store, key, @json)
    bytes = File.read!(file)
    copy = file <> ".other"
    File.ln!(file, copy)
    assert {:error, :storage} = PFAliasStore.read(store)
    File.rm!(file)
    File.ln_s!(copy, file)
    assert {:error, :storage} = PFAliasStore.read(store)
    File.rm!(file)
    File.rename!(copy, file)
    File.chmod!(file, 0o640)
    assert {:error, :storage} = PFAliasStore.read(store)
    File.chmod!(file, 0o600)

    for bad <- ["", String.replace(bytes, "443", "442"), String.duplicate("x", 66_001)] do
      File.write!(file, bad)
      assert {:error, :storage} = PFAliasStore.read(store)
      assert {:error, :storage} = PFAliasStore.save(store, key, @json)
      assert File.read!(file) == bad
      assert {:ok, nil} = PFCheckpoint.load(store)
    end
  end

  test "packet library checks the operator, bounded schema, file identity and stale writers",
       %{store: store} do
    alias GaoSense.Configd.PFLibrary
    {:ok, %{"sha256" => key}} = PFLibrary.read(store, :packets)

    item = %{
      "ingress" => "lan",
      "egress" => "",
      "source" => "192.0.2.5",
      "destination" => "192.0.2.1",
      "protocol" => "icmp",
      "expect" => %{"filter" => "none"}
    }

    body = JSON.encode!([item])
    file = Path.join(store.dir, "packets.json")

    call = fn password, args ->
      EditControl.handle(
        JSON.encode!([1, password, args]),
        &(&1 == "operator"),
        &{:ok, &1},
        nil,
        nil
      )
      |> JSON.decode!()
    end

    for args <- [["packet_read"], ["packet_save", key, body]] do
      assert [1, "error", "denied"] = call.("wrong", args)
      assert [1, "ok", ^args] = call.("operator", args)
    end

    assert [1, "error", "invalid_request"] =
             call.("operator", ["packet_save", key, String.duplicate("a", 16_385)])

    for bad <- [
          body <> "{}",
          String.replace(body, ~s("filter":), ~s("filter":"pass","filter":)),
          JSON.encode!(List.duplicate(item, 17)),
          JSON.encode!([Map.put(item, "hidden", "payload")]),
          JSON.encode!([%{item | "source" => "private.example"}]),
          String.duplicate(" ", 16_385)
        ] do
      assert {:error, _} = PFLibrary.save(store, :packets, key, bad)
      refute File.exists?(file)
    end

    {:ok, %{"sha256" => saved} = initial} = PFLibrary.save(store, :packets, key, body)
    assert Bitwise.band(File.stat!(file).mode, 0o7777) == 0o600
    {:ok, replacement} = GaoSense.PacketTests.snapshot(4, [item])
    stage = during_stage(fn _ -> PrivateFiles.replace(file, JSON.encode!(replacement)) end)
    assert {:error, :stale_revision} = PFLibrary.save(store, :packets, saved, "[]", stage)
    assert {:ok, ^replacement} = PFLibrary.read(store, :packets)
    refute replacement == initial
    copy = file <> ".bak"
    File.rename!(file, copy)
    File.ln_s!(copy, file)
    assert {:error, :storage} = PFLibrary.read(store, :packets)
    assert {:error, :storage} = PFLibrary.save(store, :packets, replacement["sha256"], "[]")
  end

  test "the edit socket requires operator authentication and never accepts an alias trial",
       %{key: key} do
    call = fn secret, args ->
      EditControl.handle(
        JSON.encode!([1, secret, args]),
        &(&1 == "operator"),
        &{:ok, &1},
        fn _ -> flunk() end,
        nil
      )
      |> JSON.decode!()
    end

    for args <- [["alias_read"], ["alias_save", key, @json]] do
      assert [1, "error", "denied"] = call.("wrong", args)
      assert [1, "ok", ^args] = call.("operator", args)
    end

    for args <- [
          ["alias_plan"],
          ["alias_trial", "1", key],
          ["alias_save", "bad", @json],
          ["alias_save", key, String.duplicate("a", 65_537)],
          ["alias_read", @json]
        ] do
      assert [1, "error", "invalid_request"] = call.("operator", args)
    end
  end
end
