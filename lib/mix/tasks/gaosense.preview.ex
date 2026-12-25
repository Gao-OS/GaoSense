defmodule Mix.Tasks.Gaosense.Preview do
  use Mix.Task

  @shortdoc "Print a FreeBSD PF candidate for the isolated lab"
  @moduledoc """
  Run `mix compile` once before redirecting `mix gaosense.preview` to a file.
  Set `--wan` and `--lan` to preview different interface names.
  No system commands are executed.
  """

  @requirements ["compile"]
  @impl true
  def run(argv) do
    case OptionParser.parse(argv, strict: [wan: :string, lan: :string, management_ip: :string]) do
      {opts, [], []} ->
        config = Map.merge(GaoSense.Lab.config(), Map.new(opts))

        case GaoSense.Policy.render(config) do
          {:ok, rules} -> IO.write(rules)
          {:error, reason} -> Mix.raise("Invalid lab policy (#{reason})")
        end

      _ ->
        Mix.raise(
          "Usage: mix gaosense.preview [--wan em0] [--lan em1] [--management-ip 192.168.50.2]"
        )
    end
  end
end
