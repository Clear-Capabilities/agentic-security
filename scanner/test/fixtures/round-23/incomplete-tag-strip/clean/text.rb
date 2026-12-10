def strip_tags(value)
  value.gsub(/<.*?>/m, '')
end
