variable "name" { type = string }
variable "instances" { type = number }
variable "subnet_id" { type = string }
variable "security_group_ids" { type = list(string) }

resource "aws_instance" "this" {
  count                  = var.instances
  ami                    = "ami-0abcdef1234567890"
  instance_type          = "t3.medium"
  subnet_id              = var.subnet_id
  vpc_security_group_ids = var.security_group_ids
  tags                   = { Name = "${var.name}-${count.index}" }
  volume_tags            = { Name = "${var.name}-${count.index}", Environment = "prod", Owner = "platform" }

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }
}

output "instance_ids" { value = aws_instance.this[*].id }
