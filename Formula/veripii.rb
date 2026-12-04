class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64

    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.3.0/veripii-v0.3.0-aarch64-apple-darwin.tar.gz"
      sha256 "912bd49f845a2d42fb5c9eff595398aeb7d335923e47cef3e153242a71aad661"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.3.0/veripii-v0.3.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "a0e11f36f9f9c2fa2ce8e2619f4a475d3519316267d624faf026c8fb4db2a266"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.3.0/veripii-v0.3.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "2a30656c83bfd59df029a337ca75c56a4f0b177d21081da9bab004d57e9ce7d3"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
