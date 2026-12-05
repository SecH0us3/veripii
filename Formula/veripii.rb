class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64

    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.4.0/veripii-v0.4.0-aarch64-apple-darwin.tar.gz"
      sha256 "b8875b0fad0dd22c1bc3903453ddc52f066822245744a7e480fe71f79b18fd3b"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.4.0/veripii-v0.4.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "6208cf8d116def6e34c15d36b10aa5bad332a4dcb7f2361c4c770276e98a4be6"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.4.0/veripii-v0.4.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "6c4d8e4cf00bedb8773e73147ffe485e47dab959f2cdb99b3dc3d5422aec9bff"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
