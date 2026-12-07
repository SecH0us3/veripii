class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64

    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.8.1/veripii-v0.8.1-aarch64-apple-darwin.tar.gz"
      sha256 "26a83752bebf9839a3e544a6e0657d442a5acba9a780085f999a14b49571d7f9"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.8.1/veripii-v0.8.1-aarch64-unknown-linux-musl.tar.gz"
      sha256 "ab29715b7394c144dfa77b44204f2c3a8da05f39db8125b9bdc1c8ac90aee6b4"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.8.1/veripii-v0.8.1-x86_64-unknown-linux-musl.tar.gz"
      sha256 "f3d023fbfcfb6f94fc1c5da8d846f27bf43f72d0552b9969487ec1fa4e887ff8"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
