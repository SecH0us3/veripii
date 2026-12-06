class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64

    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.7.0/veripii-v0.7.0-aarch64-apple-darwin.tar.gz"
      sha256 "b71c83c2dd7a75e4d6af18bd7a67025ebb879cdebafcbbf0087805f06c0f2021"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.7.0/veripii-v0.7.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "fdfd24f741f9df28ac2e998772ec0c257354008b93593b49acc924c3e3818d44"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.7.0/veripii-v0.7.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "c2ed3016af4d66424d2591defc24412f6aa4243f7aad1b27522a9fba05315a62"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
