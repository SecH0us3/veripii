class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  # macOS archive; on_linux overrides it. It is not inside on_arm because "brew tap" also loads
  # a trusted formula as Intel macOS and rejects it without a URL.
  url "https://github.com/SecH0us3/veripii/releases/download/v0.22.1/veripii-v0.22.1-aarch64-apple-darwin.tar.gz"
  sha256 "6d31b2aafe5fa3702cbef58b7a779ca0bab08dd39414fd26bc5e0907b8ec26e2"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.22.1/veripii-v0.22.1-aarch64-unknown-linux-musl.tar.gz"
      sha256 "1d20a50e24df623a66cfcaf7245647179008adf22a883ab28b5f68c92ce9d850"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.22.1/veripii-v0.22.1-x86_64-unknown-linux-musl.tar.gz"
      sha256 "5d79581a7e736b36b177c303721a6265717b62dd13de76ca63a5b86e356aae07"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
