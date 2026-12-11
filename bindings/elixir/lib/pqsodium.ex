defmodule PQSodium do
  @moduledoc """
  Zero-footgun Post-Quantum Cryptography SDK.

  Uses X25519 + ML-KEM-768 + AES-256-GCM for encryption and
  Ed25519 + ML-DSA-65 for signatures, with versioned crypto-agile envelopes.
  """

  use Rustler, otp_app: :pqsodium, crate: "pqsodium_nif"

  @spec generate_encryption_keypair() :: {binary(), binary()}
  def generate_encryption_keypair(), do: :erlang.nif_error(:nif_not_loaded)

  @spec generate_signing_keypair() :: {binary(), binary()}
  def generate_signing_keypair(), do: :erlang.nif_error(:nif_not_loaded)

  @spec encrypt(binary(), binary(), binary()) :: {:ok, binary()} | {:error, atom()}
  def encrypt(plaintext, recipient_public_key, associated_data \\ <<>>)
  def encrypt(_plaintext, _pk, _aad), do: :erlang.nif_error(:nif_not_loaded)

  @spec decrypt(binary(), binary() | [binary()], binary()) :: {:ok, binary()} | {:error, atom()}
  def decrypt(ciphertext, recipient_secret_key_or_ring, associated_data \\ <<>>)
  def decrypt(_ciphertext, _sk, _aad), do: :erlang.nif_error(:nif_not_loaded)

  @spec sign(binary(), binary()) :: {:ok, binary()} | {:error, atom()}
  def sign(_message, _signing_secret_key), do: :erlang.nif_error(:nif_not_loaded)

  @spec verify(binary(), binary(), binary()) :: boolean()
  def verify(_message, _signature, _verifying_public_key), do: :erlang.nif_error(:nif_not_loaded)
end
