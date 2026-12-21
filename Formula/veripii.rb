class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64

    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.18.0/veripii-v0.18.0-aarch64-apple-darwin.tar.gz"
      sha256 "784df3bd07b9d8cd26af7eb3ca30f19fdc267053d72c3d64d9a40c146bc36770"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.18.0/veripii-v0.18.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "9ac41489185d25f0e5fd112d07167ebfba2dd38bfa82fe26bbb47e6dac3aff8b"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.18.0/veripii-v0.18.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "cffb5877c3a7a4452bb4de0422542003c28e7a7b8a3b7cb5eb900425541e5254"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
