class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64

    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.20.0/veripii-v0.20.0-aarch64-apple-darwin.tar.gz"
      sha256 "a3464d3eb256c09bfc785bb9745dd74563f0b120073324cbd91a0f6294ef090c"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.20.0/veripii-v0.20.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "2cd8fdd863ba519943877ac3d1fbfec8651386d592cee2c23f6314a4327216a3"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.20.0/veripii-v0.20.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "1f5ccd864a53047489408e2f497ada225a684cfae39cd59c7e67ef01b1ccb213"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
