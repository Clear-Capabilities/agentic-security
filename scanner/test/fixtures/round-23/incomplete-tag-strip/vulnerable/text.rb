def strip_tags(value)
  value.gsub(/<.*?>/, '')
end
