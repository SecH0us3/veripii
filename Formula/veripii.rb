class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64

    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.11.1/veripii-v0.11.1-aarch64-apple-darwin.tar.gz"
      sha256 "0e7d6e37757405d60747da462781ae3b9bccd32141e29e5605b47598a4f41838"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.11.1/veripii-v0.11.1-aarch64-unknown-linux-musl.tar.gz"
      sha256 "3b28f76ace27f08f23db223cc1918687a9fddb2d7489f6c37f31eaf3e76ead23"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.11.1/veripii-v0.11.1-x86_64-unknown-linux-musl.tar.gz"
      sha256 "4db8b3a5c7a5fe7785dca0df2fb5dce0a8d30b01012fe3ced23434a138790c19"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
