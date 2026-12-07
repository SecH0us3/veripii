class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64

    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.8.0/veripii-v0.8.0-aarch64-apple-darwin.tar.gz"
      sha256 "ba207117feed6dc39dc14bc18e4814c05c7deb8864aaa4e4b80f3aeec937e76b"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.8.0/veripii-v0.8.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "a7925644efc0c3c1b2b14e2978d8397bcbe6c7aad4c99105e4bfd0e62019e1e4"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.8.0/veripii-v0.8.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "4030f1cc538d44191958a23cc20fbefe730b4368cfd45fb8150ea258d1d5e681"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
