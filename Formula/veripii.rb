class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64

    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.21.0/veripii-v0.21.0-aarch64-apple-darwin.tar.gz"
      sha256 "0849c326f4b05cb0caba8692eaf5a9682d360468916dff1d00ef93700661ad6c"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.21.0/veripii-v0.21.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "6d03127f425bbb52acd962a8ca93f48a1c0e1af3d973e1ba4cc84a44b87cf776"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.21.0/veripii-v0.21.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "356d51d1179121dcaf7b10217d0092791b8bb8fe4b796477ea5b20e56cabb4b2"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
