class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64

    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.22.0/veripii-v0.22.0-aarch64-apple-darwin.tar.gz"
      sha256 "bf65403bce0c9176c765b6517e8415eb5ec17ce061590830010054d2737b58c5"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.22.0/veripii-v0.22.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "6ea5802cba815752a5b62cadc1bc10cd24aa131056f88214a28bceb3a6295848"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.22.0/veripii-v0.22.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "3c402a0204b367c30f79f4563736b100a8564615d80cc1527213f25969d85361"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
