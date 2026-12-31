defmodule GaoSenseWeb.OperatorApproval do
  @moduledoc "A one-use operator form. Never send password fields in live change events."
  use Phoenix.Component

  def approval(assigns) do
    ~H"""
    <form
      method="post"
      id={"approval-#{assigns[:prefix]}#{@gate.nonce}"}
      class="edit-approval"
      phx-submit="approve"
      phx-target={@target}
      autocomplete="off"
    >
      <input type="hidden" name="nonce" value={@gate.nonce} />
      {render_slot(assigns[:inner_block] || [])}
      <label>
        Change password
        <input
          type="password"
          name="_operator_password"
          minlength="24"
          maxlength="128"
          autocomplete="off"
          required
        />
      </label>
      <div class="plan-buttons">
        <button
          :for={{verb, label} <- @actions}
          type="submit"
          name="decision"
          value={verb}
          class="btn"
        >{label}</button>
      </div>
    </form>
    """
  end
end
