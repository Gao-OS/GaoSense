defmodule GaoSense.Configd.ConfigCandidateTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.ConfigCandidate

  @source "<opnsense><system><hostname>old</hostname><domain>example.net</domain></system></opnsense>"

  test "only the two intended byte spans change, even with shared values and markup lookalikes" do
    prefix =
      ("\uFEFF<?xml version=\"1.0\"?>\r\n" <>
         """
         <opnsense>
           <!-- <system><hostname>old</hostname></system> -->
           <group foo='a /> b' bar="c > d">
             <system><domain>example.net</domain><hostname>old</hostname></system>
           </group>
           <system>
             <credential><![CDATA[<hostname>old</hostname>]]></credential>
             <user><hostname>old</hostname><key>private &amp; key</key></user>
             <user><domain>example.net</domain></user>
             <domain>
         """)
      |> String.trim_trailing()

    middle = "</domain>\r\n<secret name='edge'/> <!-- <hostname>old</hostname> -->\r\n<hostname>"
    suffix = "</hostname></system><OPNsense><settings>内网</settings></OPNsense></opnsense>\r\n"
    source = prefix <> "example.net" <> middle <> "old" <> suffix
    intended = prefix <> "lan" <> middle <> "Edge-12" <> suffix
    assert {:ok, ^intended} = ConfigCandidate.edit(source, %{hostname: "Edge-12", domain: "lan"})
  end

  test "one field can be edited independently and the old value preserved on a no-op" do
    assert {:ok, @source} = ConfigCandidate.edit(@source, %{domain: "example.net"})
    assert {:ok, changed} = ConfigCandidate.edit(@source, %{hostname: "fw-2"})
    assert changed == String.replace(@source, ">old<", ">fw-2<")
    assert {:ok, @source} = ConfigCandidate.edit(changed, %{hostname: "old"})
    host = String.duplicate("A", 63)
    domain = Enum.join([host, host, host, String.duplicate("z", 61)], ".")
    assert byte_size(domain) == 253
    assert {:ok, _} = ConfigCandidate.edit(@source, %{hostname: host, domain: domain})
  end

  test "invalid DNS labels and unsupported changes never reach the rewrite" do
    for bad <- [
          %{},
          [hostname: "fw"],
          %{"hostname" => "edge"},
          %{user: "name"},
          %{hostname: "ok", certificate: "bad"},
          %{domain: nil},
          %{hostname: true},
          %{hostname: "not.a.host"},
          %{hostname: "-bad"},
          %{hostname: "bad-"},
          %{hostname: "bad\n"},
          %{domain: "bad.local."},
          %{domain: "one..two"},
          %{domain: "underscore_name"},
          %{hostname: "edge</hostname>"},
          %{hostname: "主机"},
          %{hostname: <<255>>},
          %{hostname: String.duplicate("x", 64)},
          %{domain: Enum.join(List.duplicate(String.duplicate("x", 63), 4), ".")}
        ] do
      assert {:error, :invalid_change} = ConfigCandidate.validate(bad)
      assert {:error, :invalid_change} = ConfigCandidate.edit(@source, bad)
    end
  end

  test "refuse ambiguous or non-plain targets and never partially edit a valid sibling" do
    for bad <- [
          "",
          "<hostname/>",
          "<hostname> </hostname>",
          "<hostname enabled='1'>old</hostname>",
          "<hostname><![CDATA[old]]></hostname>",
          "<hostname>old<!-- preserve --></hostname>",
          "<hostname>o&#108;d</hostname>",
          "<hostname><name>old</name></hostname>",
          "<hostname>old</hostname><hostname>old</hostname>",
          "<hostname>old</hostname></system><system>",
          "<hostname>wrong-close</host>"
        ] do
      source = String.replace(@source, "<hostname>old</hostname>", bad)

      assert {:error, :invalid_config} =
               ConfigCandidate.edit(source, %{hostname: "fw", domain: "lan"})
    end
  end

  test "never parse an oversized source" do
    xml = String.duplicate(" ", GaoSense.Configd.Config.max_bytes() + 1)
    assert {:error, :too_large} = ConfigCandidate.edit(xml, %{hostname: "fw"})
  end
end
