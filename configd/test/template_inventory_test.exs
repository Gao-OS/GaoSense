defmodule GaoSense.Configd.TemplateInventoryTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.TemplateInventory

  @moduletag :tmp_dir

  test "counts distinct source names across overlays and includes child namespaces", %{
    tmp_dir: root
  } do
    parent = Path.join(root, "OPNsense/One")
    child = Path.join(parent, "core")
    extra = Path.join(parent, "+TARGETS.D")
    File.mkdir_p!(extra)
    File.mkdir!(child)

    File.write!(Path.join(parent, "+TARGETS"), """
    # ignored:secret
    !example:/private/path
    example2:/private/path
    """)

    File.write!(Path.join(extra, "a.TARGET"), "example:/other\nthree:/new:/cleanup\n")
    File.write!(Path.join(extra, "ignored"), "four:/ignored\n")
    File.write!(Path.join(child, "+TARGETS"), "sub:/sub\n")

    assert {:ok, ["OPNsense/One [3]", "OPNsense/One/+TARGETS.D [0]", "OPNsense/One/core [1]"]} =
             TemplateInventory.list(root)
  end

  test "missing root is empty and unsafe manifests never produce a partial list", %{tmp_dir: root} do
    assert {:ok, []} = TemplateInventory.list(Path.join(root, "missing"))
    dir = Path.join(root, "Vendor/Product")
    File.mkdir_p!(dir)
    path = Path.join(dir, "+TARGETS")
    File.write!(path, String.duplicate("k", 65_537))
    assert {:error, :unavailable} = TemplateInventory.list(root)
    File.rm!(path)
    File.ln_s!("/dev/null", path)
    assert {:error, :unavailable} = TemplateInventory.list(root)
    File.rm!(path)
    File.ln_s!(root, Path.join(dir, "+TARGETS.D"))
    assert {:error, :unavailable} = TemplateInventory.list(root)
  end
end
