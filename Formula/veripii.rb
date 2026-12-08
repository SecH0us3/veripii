class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64

    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.10.0/veripii-v0.10.0-aarch64-apple-darwin.tar.gz"
      sha256 "ea0702e43b9b7672c186880c5e46f06f700e64b59bb182b26f8531aeaaf44be3"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.10.0/veripii-v0.10.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "cb970a9893259cd7a966ce9354607b9ecf10a5ecd2f0f1ae93f59104efc84f13"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.10.0/veripii-v0.10.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "7ae8abd069dc96f0da06f283bc850c2aea55c127182c9fa1fec8b9a191e5b532"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
