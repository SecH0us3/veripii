class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64

    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.5.0/veripii-v0.5.0-aarch64-apple-darwin.tar.gz"
      sha256 "31168f967d697d248285404bff0514f33d7a0a25d1e23341f190bcbb31bc3034"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.5.0/veripii-v0.5.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "360f1c94c90e91959a778c556414e276992a4aeecaefccf7521e63e3491cee09"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.5.0/veripii-v0.5.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "3c14f70bedae0af645bb35b4fd59dbdada776e4e7d2737165bf93b7d68f33b33"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
