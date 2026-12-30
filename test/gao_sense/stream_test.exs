defmodule GaoSense.Configd.StreamTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.Client
  @moduletag :tmp_dir

  test "only two bounded stream actions can be pulled" do
    for {name, seconds, count} <- [
          {"template.reload", 1, 1},
          {"system.cpu.stream", 1, 31},
          {"interface.stream.traffic", 4, 1},
          {"interface.stream.traffic", 0, 1},
          {"interface.stream.traffic", 1.0, 2},
          {"system.cpu.stream", 1, 0}
        ] do
      assert {:error, :invalid_parameters} = Client.stream(name, seconds, count)
    end
  end

  test "an unreachable daemon ends the series with a single error", %{tmp_dir: dir} do
    {:ok, stream} = Client.stream("system.cpu.stream", 2, 30, Path.join(dir, "missing.sock"))
    assert [{:error, :unavailable}] = Enum.to_list(stream)
  end
end
