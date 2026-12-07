class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64

    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.9.1/veripii-v0.9.1-aarch64-apple-darwin.tar.gz"
      sha256 "26c905ce5d4da488b6d81ce38f303baf46edc8c8f8857c5a7403174c9a08737c"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.9.1/veripii-v0.9.1-aarch64-unknown-linux-musl.tar.gz"
      sha256 "b4c129894b32a231cd716c488f59e9828838c3e77e05b40eab30318cc91a4276"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.9.1/veripii-v0.9.1-x86_64-unknown-linux-musl.tar.gz"
      sha256 "48a0c5ff3293380b7a7325782e07deb2154f177a09e3c5bcc5911d0bce14640f"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
