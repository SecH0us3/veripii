class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64

    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.16.0/veripii-v0.16.0-aarch64-apple-darwin.tar.gz"
      sha256 "6306d23da49e365123654caf79cdc1356b44ebbc3674defc7a084d6ceb123eaf"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.16.0/veripii-v0.16.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "9d393649528697b613f866288eb54eb393510e8b95515784d610e6c19f656c20"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.16.0/veripii-v0.16.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "f56636a2ca012c49a6cf829f19a7d020977e938cd665266afe44376656b4a8a0"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
