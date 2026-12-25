defmodule GaoSense.PreviewTest do
  use ExUnit.Case, async: true
  import ExUnit.CaptureIO

  alias GaoSense.{Lab, Policy}
  alias Mix.Tasks.Gaosense.Preview

  test "stdout contains just the policy" do
    assert {:ok, expected} = Policy.render(Lab.config())
    assert capture_io(fn -> Preview.run([]) end) == expected
  end

  test "renders a second isolated candidate without changing the default" do
    args = ~w(--lan gsl0 --wan gsw0 --management-ip 192.168.50.3)
    text = capture_io(fn -> Preview.run(args) end)
    assert text =~ "nat on gsw0"
    assert text =~ "on gsl0 inet proto tcp from 192.168.50.3"
    refute text =~ "192.168.50.2 "
    assert Lab.config().management_ip == "192.168.50.2"
  end

  test "refuses invalid input and unknown options before writing rules" do
    for args <- [~w(--apply), ~w(--lan em0), ~w(--management-ip 203.0.113.1), ["extra"]] do
      assert capture_io(fn ->
               assert_raise Mix.Error, fn -> Preview.run(args) end
             end) == ""
    end
  end
end
