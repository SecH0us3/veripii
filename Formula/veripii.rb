class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64

    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.2.0/veripii-v0.2.0-aarch64-apple-darwin.tar.gz"
      sha256 "b866ef7d3a9f4b229f0a5708fda892f3d2e1fe1e8b562ca747fe48779867d11d"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.2.0/veripii-v0.2.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "1eb3ec31673cb7dc5aef36fe3901e29548e25a343fb81cf50f77d9f102d20231"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.2.0/veripii-v0.2.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "93fd1694976487c492ba4ff56e1f6938cb3269c1d1605f7e0e6ced44e33eb980"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
