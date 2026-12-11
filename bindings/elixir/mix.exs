defmodule PQSodium.MixProject do
  use Mix.Project

  def project do
    [
      app: :pqsodium,
      version: "0.1.0",
      elixir: "~> 1.15",
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      description: "Zero-footgun Post-Quantum Cryptography SDK for Elixir",
      package: [
        licenses: ["MIT", "Apache-2.0"],
        files: ~w(lib native mix.exs README.md)
      ]
    ]
  end

  def application do
    [extra_applications: [:logger]]
  end

  defp deps do
    [
      {:rustler, "~> 0.35", runtime: false}
    ]
  end
end
