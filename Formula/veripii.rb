class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  # macOS archive; on_linux overrides it. It is not inside on_arm because "brew tap" also loads
  # a trusted formula as Intel macOS and rejects it without a URL.
  url "https://github.com/SecH0us3/veripii/releases/download/v0.22.2/veripii-v0.22.2-aarch64-apple-darwin.tar.gz"
  sha256 "612f8c825c4bcc1dd9332cc467fdb0e06720d79d7f9593722dce23569971f6ad"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.22.2/veripii-v0.22.2-aarch64-unknown-linux-musl.tar.gz"
      sha256 "a9a44e8f3c44d3e026504416f74948d97a74ea9f4fd396d8f5710081e3ce188e"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.22.2/veripii-v0.22.2-x86_64-unknown-linux-musl.tar.gz"
      sha256 "8f8f08d2477ee40918d528eeb8b33b2e55ba9f1e83df138ce7f2b4bd47330572"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
