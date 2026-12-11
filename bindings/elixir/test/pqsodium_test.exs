defmodule PQSodiumTest do
  use ExUnit.Case

  test "encrypt and decrypt roundtrip" do
    {pk, sk} = PQSodium.generate_encryption_keypair()
    {:ok, ct} = PQSodium.encrypt("hello elixir", pk, "ctx")
    assert {:ok, "hello elixir"} = PQSodium.decrypt(ct, sk, "ctx")
  end

  test "keyring rotation" do
    {pk1, sk1} = PQSodium.generate_encryption_keypair()
    {pk2, sk2} = PQSodium.generate_encryption_keypair()

    {:ok, ct1} = PQSodium.encrypt("v1", pk1)
    {:ok, ct2} = PQSodium.encrypt("v2", pk2)

    assert {:ok, "v1"} = PQSodium.decrypt(ct1, [sk2, sk1])
    assert {:ok, "v2"} = PQSodium.decrypt(ct2, [sk2, sk1])
  end

  test "sign and verify" do
    {pk, sk} = PQSodium.generate_signing_keypair()
    {:ok, sig} = PQSodium.sign("payload", sk)
    assert PQSodium.verify("payload", sig, pk) == true
    assert PQSodium.verify("tampered", sig, pk) == false
  end
end
