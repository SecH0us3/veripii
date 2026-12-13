class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/SecH0us3/veripii"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64

    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.12.0/veripii-v0.12.0-aarch64-apple-darwin.tar.gz"
      sha256 "d067dadd87a6b9fc6e43bd853bb982178b95067e848a27c6136be0cea1808d6c"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.12.0/veripii-v0.12.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "76e4a1ac87c7367f4ff40570752b1dd9f5fefeb4674a21d3026518e76ffa6bde"
    end

    on_intel do
      url "https://github.com/SecH0us3/veripii/releases/download/v0.12.0/veripii-v0.12.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "69f41b40009cc59dbc6c8716a691a9efe6a681119b45a55aff93d3c9535a9e6a"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
