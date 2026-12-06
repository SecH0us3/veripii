class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64

    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.6.0/veripii-v0.6.0-aarch64-apple-darwin.tar.gz"
      sha256 "a551720f776cdfd6cd2ada12276c47fe8bc51ede565b5678ef95b62da279ec34"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.6.0/veripii-v0.6.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "a47e8533f926be426f439ab0781b200b1938d1b02015b8d698514a86b0f2a23b"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.6.0/veripii-v0.6.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "8fb6a89c935b63d40c678553f848cef7c289f143010be4307b69105e3dce3828"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
