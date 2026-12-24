class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64

    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.19.0/veripii-v0.19.0-aarch64-apple-darwin.tar.gz"
      sha256 "4dd8dca654369b8de32a824fd5d5f3aa15eb705d4a568c1c7a4a7d53ef399629"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.19.0/veripii-v0.19.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "dcfb891a29c5107e32614da65d785a3b50db00a1baa9a830c8e83c7812c502ac"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.19.0/veripii-v0.19.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "acc4d3e2c6b9185afce05ae1a9d514f049473aad3d9a75fdd678140bf3191bef"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
