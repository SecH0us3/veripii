class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64

    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.9.0/veripii-v0.9.0-aarch64-apple-darwin.tar.gz"
      sha256 "c2d3a4b285cae7d2391cb9a12bad5b06158e0313f752d74ab9d7db1b5fcc82cb"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.9.0/veripii-v0.9.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "b96548387a0c6e0a090043aa030126c88ee15fcb85ad1bdfb8b8cac51f55d191"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.9.0/veripii-v0.9.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "9e60caaf156c9bbf88ce573d6492997d1df841272b0584dffa430961ca179017"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
