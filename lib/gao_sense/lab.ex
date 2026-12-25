defmodule GaoSense.Lab do
  @moduledoc "Isolated two-NIC example shared by the preview and recovery exercise."

  def config do
    %{
      wan: "em0",
      lan: "em1",
      lan_cidr: "192.168.50.0/24",
      management_ip: "192.168.50.2",
      management_port: 443
    }
  end
end
