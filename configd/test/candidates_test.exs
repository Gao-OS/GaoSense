defmodule GaoSense.Configd.CandidatesTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.Candidates
  import Bitwise, only: [band: 2]

  @xml """
  <opnsense><system><hostname>OPNsense</hostname><domain>internal</domain>
  <user><password>PRIVATE</password></user></system></opnsense>
  """
  @stage ~w(stage 0 edge example.net)

  @moduletag :tmp_dir
  setup %{tmp_dir: dir} do
    File.chmod!(dir, 0o700)
    %{dir: dir, state: Path.join(dir, "candidates.state")}
  end

  defp run(dir, argv, time \\ 100_000), do: Candidates.run(@xml, dir, argv, fn -> time end)

  test "only confirmed patches can be exported, once, with private permissions", %{
    dir: dir,
    state: state
  } do
    assert {:ok, %{revision: 0, id: id, expires_at: 160_000}} = run(dir, @stage)
    assert {:ok, %{history: [%{revision: 0}], pending: %{id: ^id}}} = run(dir, ["history"])
    assert {:error, :unknown_revision} = run(dir, ~w(export 1))
    assert {:error, :unknown_revision} = run(dir, ~w(export 0))
    assert {:ok, %{revision: 1, hostname: "edge"}} = run(dir, ["confirm", id])
    assert File.ls!(dir) == ["candidates.state"]
    assert band(File.stat!(state).mode, 0o777) == 0o600
    refute File.read!(state) =~ "PRIVATE"
    assert {:ok, %{revision: 1, file: "candidate-1.xml"}} = run(dir, ~w(export 1))
    file = Path.join(dir, "candidate-1.xml")
    assert band(File.stat!(file).mode, 0o777) == 0o600

    assert File.read!(file) ==
             @xml
             |> String.replace("OPNsense", "edge")
             |> String.replace("internal", "example.net")

    assert {:error, :already_exported} = run(dir, ~w(export 1))
  end

  test "stale writes, old IDs and parallel stages cannot modify another pending revision", %{
    dir: dir
  } do
    assert {:ok, %{id: old}} = run(dir, @stage)
    assert {:error, :busy} = run(dir, @stage)
    assert {:ok, %{revision: 0}} = run(dir, ["cancel", old])
    assert {:ok, %{id: current}} = run(dir, @stage)
    refute current == old
    assert {:error, :invalid_id} = run(dir, ["confirm", old])
    assert {:error, :invalid_id} = run(dir, ["cancel", old])
    assert {:ok, %{revision: 1}} = run(dir, ["confirm", current])
    assert {:error, :stale_revision} = run(dir, @stage)
    assert {:error, :stale_revision} = run(dir, ~w(restore 0 0))
    assert {:error, :unknown_revision} = run(dir, ~w(restore 1 5))
    assert {:ok, %{id: id, revision: 1}} = run(dir, ~w(restore 1 0))
    assert {:ok, %{revision: 2, hostname: "OPNsense"}} = run(dir, ["confirm", id])
    assert {:ok, %{file: name}} = run(dir, ~w(export 2))
    assert File.read!(Path.join(dir, name)) == @xml
  end

  test "the deadline survives independent invocations and a backwards clock invalidates a trial",
       %{dir: dir} do
    for now <- [160_000, 99_999] do
      assert {:ok, %{id: id}} = run(dir, @stage)
      assert {:ok, %{pending: %{id: ^id}}} = run(dir, ["history"], 159_999)
      assert {:error, :invalid_id} = run(dir, ["confirm", id], now)
      assert {:ok, %{revision: 0, pending: nil}} = run(dir, ["history"])
      assert {:error, :unknown_revision} = run(dir, ~w(export 1))
    end
  end

  test "a deadline crossed during commit cannot be undone by a clock correction", %{dir: dir} do
    assert {:ok, %{id: id}} = run(dir, @stage)
    {:ok, ticks} = Agent.start_link(fn -> [159_999, 160_000] end)
    clock = fn -> Agent.get_and_update(ticks, fn [now | next] -> {now, next} end) end
    assert {:error, :invalid_id} = Candidates.run(@xml, dir, ["confirm", id], clock)
    Agent.stop(ticks)

    assert {:error, :invalid_id} = run(dir, ["confirm", id], 159_999)
    assert {:ok, %{revision: 0, pending: nil}} = run(dir, ["history"])
    assert File.ls!(dir) == ["candidates.state"]
  end

  test "any change in the original bytes invalidates the workspace", %{dir: dir, state: state} do
    assert {:ok, %{id: id}} = run(dir, @stage)
    original = File.read!(state)
    changed = String.replace(@xml, "PRIVATE", "different")

    for argv <- [["history"], ["confirm", id], ["cancel", id], @stage, ~w(export 1)] do
      assert {:error, :base_changed} = Candidates.run(changed, dir, argv)
    end

    assert File.read!(state) == original
  end

  test "only sixteen newest revisions remain addressable", %{dir: dir} do
    for rev <- 0..16 do
      assert {:ok, %{id: id}} = run(dir, ["stage", to_string(rev), "edge-#{rev}", "internal"])
      assert {:ok, _} = run(dir, ["confirm", id])
    end

    assert {:ok, %{revision: 17, history: rows}} = run(dir, ["history"])
    assert Enum.map(rows, & &1.revision) == Enum.to_list(17..2//-1)
    assert {:error, :unknown_revision} = run(dir, ~w(restore 17 1))
    assert {:ok, %{hostname: "edge-1"}} = run(dir, ~w(restore 17 2))
  end

  test "unsafe state paths, permissions and corrupt records fail closed", %{
    dir: dir,
    state: state
  } do
    File.chmod!(dir, 0o755)
    assert {:error, :storage} = run(dir, ["history"])
    File.chmod!(dir, 0o700)
    File.ln_s!("missing", state)
    assert {:error, :storage} = run(dir, ["history"])
    File.rm!(state)
    assert {:ok, _} = run(dir, ["history"])
    File.chmod!(state, 0o644)
    assert {:error, :storage} = run(dir, ["history"])
    File.chmod!(state, 0o600)
    File.write!(state, File.read!(state) <> "!")
    assert {:error, :storage} = run(dir, ["history"])
    bad = :crypto.hash(:sha256, @xml) <> JSON.encode!([[[3, "edge", "internal"]], nil])
    File.write!(state, "GXC1" <> :crypto.hash(:sha256, bad) <> bad)
    assert {:error, :storage} = run(dir, ["history"])
  end

  test "bad edits, no-ops, unsafe export targets and unknown verbs are rejected", %{
    dir: dir,
    state: state
  } do
    assert {:error, :invalid_parameters} = run(dir, ["apply"])
    assert {:error, :invalid_change} = run(dir, ~w(stage 0 ../edge internal))
    assert {:error, :unchanged} = run(dir, ~w(stage 0 OPNsense internal))
    assert {:ok, %{id: id}} = run(dir, @stage)
    assert {:ok, _} = run(dir, ["confirm", id])
    File.ln_s!(state, Path.join(dir, "candidate-1.xml"))
    assert {:error, :already_exported} = run(dir, ~w(export 1))
    assert {:ok, %{revision: 1}} = run(dir, ["history"])
  end
end
