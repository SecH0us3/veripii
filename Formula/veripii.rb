class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64

    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.14.0/veripii-v0.14.0-aarch64-apple-darwin.tar.gz"
      sha256 "559df246fb9f789b8c066b08a29b29e44a8bc9d6e211147bb5249631018f9561"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.14.0/veripii-v0.14.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "ea4ff81e64d26ed3beafb2ccd7a19ec1fd0bcb247622c98ac1e12ffa1875654e"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.14.0/veripii-v0.14.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "4407ffbf67793860e0330b840ac70335ad64b391c3b2efe843340c54ab5eacd1"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
