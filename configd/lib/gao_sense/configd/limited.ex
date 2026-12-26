defmodule GaoSense.Configd.Limited do
  @moduledoc false
  defstruct limit: 2_097_152

  defimpl Collectable do
    def into(%{limit: limit}) do
      {{limit, []},
       fn
         {left, chunks}, {:cont, data} when byte_size(data) <= left ->
           {left - byte_size(data), [data | chunks]}

         _, {:cont, _} ->
           throw(:too_large)

         {_, chunks}, :done ->
           chunks |> Enum.reverse() |> IO.iodata_to_binary()

         _, :halt ->
           :ok
       end}
    end
  end
end
