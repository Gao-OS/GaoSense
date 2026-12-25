const csrf = document.querySelector('meta[name="csrf-token"]').content
const socket = new LiveView.LiveSocket("/live", Phoenix.Socket, {params: {_csrf_token: csrf}})
socket.connect()
