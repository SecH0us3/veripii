class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64

    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.17.0/veripii-v0.17.0-aarch64-apple-darwin.tar.gz"
      sha256 "bf51bffd907415b5aa3b89c812a7f03e10886f1e53b7966288b06fb10509403c"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.17.0/veripii-v0.17.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "35d2590710cab30e9ed6b4153234178020d9eb0d8b60da4ded5b01e63993419f"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.17.0/veripii-v0.17.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "41d2dc8c852f0fce7d142f115d62af036c906c196db9e7f0a3eef1a6ea9e460e"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
