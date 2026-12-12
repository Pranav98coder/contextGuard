resource "aws_security_group" "app" {
  name = "acme-orders-sg"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "exports" {
  bucket = "acme-order-exports"
  acl    = "public-read"
}

resource "aws_db_instance" "orders" {
  identifier        = "acme-orders"
  engine            = "postgres"
  instance_class    = "db.t3.micro"
  storage_encrypted = false
}
