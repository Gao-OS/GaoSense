# Disposable VNET only. Reply to a fixed requesting router on this epair.
{:ok, index} = :net.if_name2index(~c"peer0")
{:ok, socket} = :socket.open(:inet6, :dgram, :udp)
:ok = :socket.bind(socket, %{family: :inet6, port: 547, addr: :any})

# FreeBSD's OTP 28 build exposes neither symbolic multicast join option.
# IPV6_JOIN_GROUP (12) takes struct ipv6_mreq with a native interface index.
:ok =
  case :os.type() do
    {:unix, :freebsd} ->
      :socket.setopt_native(
        socket,
        {:ipv6, 12},
        <<0xFF02::16, 0::80, 1::16, 2::16, index::native-32>>
      )

    _ ->
      group = %{multiaddr: {0xFF02, 0, 0, 0, 0, 0, 1, 2}, interface: index}
      :socket.setopt(socket, :ipv6, :add_membership, group)
  end

client = <<1::16, 10::16, 3::16, 1::16, 2, 0, 0, 0, 0, 1>>
server = <<2::16, 10::16, 3::16, 1::16, 2, 0, 0, 0, 0, 2>>
File.write!("/var/run/gaosense-gateway/peer-ready", "ok")

for {kind, n} <- [{1, 11}, {3, 11}, {5, 12}, {5, 12}] do
  {:ok, {%{port: 546, scope_id: ^index} = peer, <<^kind, xid::24, options::binary>>}} =
    :socket.recvfrom(socket, 2048, [], 60_000)

  true = :binary.match(options, client) != :nomatch
  true = :binary.match(options, server) != :nomatch == (kind != 1)

  true =
    :binary.match(options, <<25::16, 41::16, 7::32, 0::64, 26::16, 25::16, 0::64, 56>>) !=
      :nomatch

  reply = if kind == 1, do: 2, else: 7

  pd =
    <<25::16, 41::16, 7::32, 8::32, 50::32, 26::16, 25::16, 60::32, 120::32, 56, 0x20010DB8::32,
      n::16, 0::80>>

  :ok = :socket.sendto(socket, <<reply, xid::24>> <> client <> server <> pd, peer)
end

:socket.close(socket)
