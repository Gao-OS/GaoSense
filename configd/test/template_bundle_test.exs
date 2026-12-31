defmodule GaoSense.Configd.TemplateBundleTest do
  use ExUnit.Case, async: true
  import Bitwise, only: [band: 2]
  alias GaoSense.Configd.{Config, TemplateBundle, Templates}
  import TemplateBundle, only: [request: 2]

  @on "<opnsense><dnsmasq><enable>1</enable></dnsmasq><token>SECRET</token></opnsense>"
  @off "<opnsense/>"

  setup %{tmp_dir: root} do
    File.chmod!(root, 0o700)
    uid = File.stat!(root).uid
    path = Path.join(root, "config.xml")
    File.write!(path, @on)
    File.chmod!(path, 0o600)
    source = %{path: path, uid: uid, lock: fn ^path, run -> run.(fn -> true end) end}
    %{store: %{dir: Path.join(root, "templates"), uid: uid, source: source}}
  end

  @moduletag :tmp_dir

  test "render exact boolean conditions with no interpolated config values" do
    {:ok, tree} =
      Config.parse("""
      <opnsense><OPNsense>
        <Kea><dhcp4><general><enabled>1</enabled><interfaces>PRIVATE</interfaces></general></dhcp4></Kea>
        <TrafficShaper><rules><rule><enabled>1</enabled></rule></rules></TrafficShaper>
        <Netflow><collect><enable>1</enable></collect></Netflow>
      </OPNsense></opnsense>
      """)

    data = Map.new(Templates.bundle(tree, true), fn [name, value] -> {name, value} end)
    refute inspect(data) =~ "PRIVATE"
    assert data["kea"] =~ "/usr/local/opnsense/scripts/kea/setup.sh"

    assert ["kea", "kea_enable=\"YES\"\nkea_setup=\"/usr/local/sbin/pluginctl -c kea_sync\"\n"] in Templates.bundle(
             tree,
             false
           )

    assert data["keactrl.conf"] =~ "dhcp4=yes"
    assert data["flowd.conf"] =~ "flow source 127.0.0.1"

    assert ["flowd.conf", legacy] =
             Enum.find(Templates.bundle(tree, false), fn [key, _] -> key == "flowd.conf" end)

    assert legacy =~ "flow source 0.0.0.0/0"
    assert data["ipfw"] =~ "firewall_enable=\"YES\""
    assert data["captiveportal"] =~ "captiveportal_enable=\"NO\""
    assert data["dnctl"] =~ "dnctl_enable=\"NO\""
    assert data["flowd"] =~ "flowd_enable=\"YES\""
    assert data["flowd_aggregate"] =~ "flowd_aggregate_enable=\"YES\""
    assert data["netflow"] =~ "netflow_enable=\"NO\""
    assert data["syslog_ng"] =~ "syslog_ng_skip=\"YES\""
  end

  test "deterministic preview binds the XML and revision, rollback works offline", %{store: store} do
    assert {:ok, %{revision: 0, generation: id, sha256: sha} = first} =
             request(store, ["preview"])

    assert {:ok, ^first} = request(store, ["preview"])
    refute inspect(first) =~ "SECRET"
    assert length(first.files) == 14
    assert File.ls!(store.dir) == ["current.json"]
    args = ["apply", "0", sha]
    File.write!(store.source.path, @on <> "\n")
    assert {:error, :stale_preview} = request(store, args)
    File.write!(store.source.path, @on)
    assert {:ok, %{active: ^id, revision: 1}} = request(store, args)
    assert {:error, :stale_preview} = request(store, args)
    assert {:ok, %{generation: ^id, sha256: new_sha}} = request(store, ["preview"])
    assert new_sha != sha
    assert {:ok, %{revision: 1}} = request(store, ["apply", "1", new_sha])

    for [file, value] <- first.files do
      path = Path.join([store.dir, id, file])
      assert File.read!(path) == value
      assert band(File.stat!(path).mode, 0o7777) == 0o600
    end

    assert File.read!(store.source.path) == @on
    File.rm!(store.source.path)
    assert {:ok, %{active: nil, revision: 2}} = request(store, ["restore", "1", "0"])
    assert {:error, :stale_preview} = request(store, ["restore", "1", "0"])
    assert {:ok, %{active: ^id, revision: 3}} = request(store, ["restore", "2", "1"])
    assert {:ok, %{active: ^id, revision: 3}} = request(store, ["history"])
  end

  for {size, excluded} <- [
        {10, ~w(hostwatch suricata flowd.conf keactrl.conf)},
        {12, ~w(flowd.conf keactrl.conf)}
      ] do
    test "#{size}-file generations remain verifiable after a fourteen-file publish", %{
      store: store
    } do
      assert {:ok, %{files: files}} = request(store, ["preview"])
      old = Enum.reject(files, fn [key, _] -> key in unquote(excluded) end)
      digest = fn data -> GaoSense.Configd.PFPreviewCLI.digest(JSON.encode!(data)) end
      id = digest.([1, old])
      dir = Path.join(store.dir, id)
      File.mkdir!(dir)
      File.chmod!(dir, 0o700)

      for [name, bytes] <- old do
        :ok = GaoSense.Configd.PrivateFiles.replace(Path.join(dir, name), bytes)
      end

      previous = [1, 1, [id, nil]]
      marker = JSON.encode!([previous, digest.(previous)])
      :ok = GaoSense.Configd.PrivateFiles.replace(Path.join(store.dir, "current.json"), marker)
      assert {:ok, %{revision: 1, active: ^id}} = request(store, ["history"])
      assert %{revision: 2, active: new_id} = apply_current(store)
      assert new_id != id
      assert {:ok, %{revision: 3, active: ^id}} = request(store, ["restore", "2", "1"])
      File.rm!(Path.join([store.dir, new_id, "hostwatch"]))
      File.rm!(Path.join([store.dir, new_id, "suricata"]))
      assert {:error, :storage} = request(store, ["history"])
    end
  end

  test "process death after staging never selects the candidate, then restart reclaims it", %{
    store: store
  } do
    %{active: first} = apply_current(store)
    File.write!(store.source.path, @off)
    {:ok, %{sha256: sha, generation: id}} = request(store, ["preview"])
    parent = self()

    interrupted =
      put_in(store.source.lock, fn _, _ ->
        send(parent, {:ready, self()})
        Process.sleep(:infinity)
      end)

    {pid, ref} = spawn_monitor(fn -> request(interrupted, ["apply", "1", sha]) end)
    assert_receive {:ready, ^pid}, 5_000
    Process.exit(pid, :kill)
    assert_receive {:DOWN, ^ref, :process, ^pid, :killed}
    assert File.dir?(Path.join(store.dir, id))
    # Also simulate a partially written file and an uncommitted manifest.
    File.write!(Path.join([store.dir, id, "kea"]), "")
    temp = Path.join(store.dir, ".stage-" <> String.duplicate("X", 24))
    File.write!(temp, "[")
    File.chmod!(temp, 0o600)
    assert {:ok, %{active: ^first, revision: 1}} = request(store, ["history"])
    refute File.exists?(temp)
    refute File.exists?(Path.join(store.dir, id))
    assert {:ok, %{active: ^id, revision: 2}} = request(store, ["apply", "1", sha])
  end

  test "revalidate the exact XML under lock, including after staging", %{store: store} do
    changing =
      put_in(store.source.lock, fn path, run ->
        File.write!(path, @off)
        run.(fn -> true end)
      end)

    {:ok, %{sha256: sha}} = request(store, ["preview"])
    assert {:error, :config_changed} = request(changing, ["apply", "0", sha])
    assert {:ok, %{revision: 0, active: nil}} = request(store, ["history"])
    assert File.ls!(store.dir) == ["current.json"]
  end

  test "bounded history retains referenced generations and expires older revisions", %{
    store: store
  } do
    ids =
      for i <- 1..12 do
        [dns, flow, monit, shaper] = Integer.digits(i + 16, 2) |> tl()

        File.write!(store.source.path, """
        <opnsense><dnsmasq><enable>#{dns}</enable></dnsmasq>
          <OPNsense>
            <monit><general><enabled>#{monit}</enabled></general></monit>
            <Netflow><collect><enable>#{flow}</enable></collect></Netflow>
            <TrafficShaper><pipes><pipe><enabled>#{shaper}</enabled></pipe></pipes></TrafficShaper>
          </OPNsense>
        </opnsense>
        """)

        assert %{revision: ^i, active: id} = apply_current(store)
        id
      end

    assert {:ok, %{revision: 12, history: history}} = request(store, ["history"])
    assert Enum.map(history, & &1.revision) == Enum.to_list(12..5//-1)
    assert length(Enum.uniq(ids)) == 12
    assert Enum.sort(File.ls!(store.dir)) == Enum.sort(["current.json" | Enum.take(ids, -8)])
    assert {:error, :invalid_parameters} = request(store, ["restore", "12", "4"])
    assert {:ok, %{revision: 13}} = request(store, ["restore", "12", "5"])
  end

  test "a missing marker or damaged referenced content fails closed", %{store: store} do
    %{active: id} = apply_current(store)
    marker = Path.join(store.dir, "current.json")
    bytes = File.read!(marker)
    File.rm!(marker)
    assert {:error, :storage} = request(store, ["history"])
    # A syntactically valid but damaged selection must never trigger collection.
    File.write!(marker, String.replace(bytes, id, String.duplicate("0", 64)))
    File.chmod!(marker, 0o600)
    assert {:error, :storage} = request(store, ["history"])
    File.write!(marker, bytes)
    file = Path.join([store.dir, id, "dnsmasq"])
    File.write!(file, "changed")
    assert {:error, :storage} = request(store, ["restore", "1", "0"])
    assert File.read!(marker) == bytes
    assert File.read!(file) == "changed"
  end

  test "never traverse symlinks or delete unrelated content during recovery", %{store: store} do
    %{active: id} = apply_current(store)
    orphan = Path.join(store.dir, String.duplicate("0", 64))
    File.ln_s!(Path.join(store.dir, id), orphan)
    assert {:error, :storage} = request(store, ["history"])
    File.rm!(orphan)
    File.mkdir!(orphan)
    File.chmod!(orphan, 0o700)
    file = Path.join(orphan, "dnsmasq")
    File.ln_s!(store.source.path, file)
    assert {:error, :storage} = request(store, ["history"])
    assert File.lstat!(file).type == :symlink
    assert File.read!(store.source.path) == @on
    File.rm!(file)
    unknown = Path.join(orphan, "unmanaged")
    File.write!(unknown, "keep")
    assert {:error, :storage} = request(store, ["history"])
    assert File.read!(unknown) == "keep"
  end

  defp apply_current(store) do
    {:ok, %{revision: rev, sha256: sha}} = request(store, ["preview"])
    {:ok, result} = request(store, ["apply", to_string(rev), sha])
    result
  end
end
