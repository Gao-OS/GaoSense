defmodule GaoSense.Configd.ReportSamplerTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.ReportSampler

  @moduletag :tmp_dir

  test "require a private single-link regular marker with approved groups in a trusted directory",
       %{tmp_dir: dir} do
    path = Path.join(dir, "reports.conf")
    %{uid: uid, gid: gid} = File.stat!(dir)
    File.chmod!(dir, 0o700)
    read = fn -> ReportSampler.enabled(path, uid, gid) end

    for bytes <- [
          "",
          "pf\npf",
          "pf\nunknown",
          "traffic",
          "pf\ntraffic",
          "pf\ncapture",
          "dns",
          "dnsbl",
          "feed",
          "ha",
          "probe",
          "trace",
          "/tmp/policy",
          "pf\npolicy\nipsec\npools\nmonit\n",
          String.duplicate("a", 129)
        ] do
      File.write!(path, bytes)
      File.chmod!(path, 0o600)
      assert read.() == []
    end

    File.write!(path, "pf\npolicy\nbpf\nshaper\n")
    assert read.() == ~w(pf policy bpf shaper)
    assert ReportSampler.enabled(path, uid + 1, gid) == []
    assert ReportSampler.enabled(path, uid, gid + 1) == []
    File.ln_s!(path, path <> ".link")
    assert ReportSampler.enabled(path <> ".link", uid, gid) == []
    File.chmod!(path, 0o640)
    assert read.() == []
    File.chmod!(path, 0o600)
    File.chmod!(dir, 0o770)
    assert read.() == []
    File.chmod!(dir, 0o700)
    File.ln!(path, path <> ".hard")
    assert read.() == []
  end

  test "at most two collections run at a time and timed out or failed groups never publish" do
    owner = self()

    collect = fn group ->
      send(owner, {:worker, group, self()})

      case group do
        "pf" -> Process.sleep(:infinity)
        "policy" -> Process.sleep(:infinity)
        "ipsec" -> raise "private"
        "shaper" -> {:ok, "counters", 1}
      end
    end

    publish = fn group, bytes -> send(owner, {:published, group, bytes}) end

    task =
      Task.async(fn ->
        ReportSampler.sample(~w(pf policy ipsec shaper), collect, publish, 200)
      end)

    assert_receive {:worker, a, first}, 1000
    assert_receive {:worker, b, second}, 1000
    assert Enum.sort([a, b]) == ~w(pf policy)
    refute_receive {:worker, _, _}, 20
    assert :ok = Task.await(task)
    refute Process.alive?(first) or Process.alive?(second)
    assert_received {:published, "shaper", "counters"}
    refute_received {:published, _, _}
  end
end
