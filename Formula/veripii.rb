class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64

    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.15.0/veripii-v0.15.0-aarch64-apple-darwin.tar.gz"
      sha256 "18ec9fdea8a0056e98e254510e7f6c35e51ffb5fb3e99d9a54763512d6f8aff6"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.15.0/veripii-v0.15.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "04d5f075954a85d6b97bb801e91f811cd3e1c6eaccb191d51c1273353c5bb92c"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.15.0/veripii-v0.15.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "7876a68c43fdcae55b22acc05f5b9bb576c1be14f44f6604b3581bdc21b73c0c"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
