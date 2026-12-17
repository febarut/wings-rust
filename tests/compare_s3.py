"""Run the daemon comparison with signed multipart transfers to disposable RustFS."""
import os
import secrets
import subprocess
import sys

import boto3
import requests
from botocore.config import Config
from botocore.exceptions import ClientError
from compare_daemons import compare, port, wait_for


class Storage:
    def __init__(self, endpoint, access, secret):
        self.client = boto3.client("s3",endpoint_url=endpoint,region_name="us-east-1",
                                   aws_access_key_id=access,aws_secret_access_key=secret,
                                   config=Config(signature_version="s3v4"))
        def ready():
            try:
                self.client.list_buckets()
                return True
            except ClientError as error:
                if error.response["ResponseMetadata"]["HTTPStatusCode"] != 503:
                    raise
                return False

        wait_for(ready, 45)
        self.client.create_bucket(Bucket="wings-test")

    def start(self, key, size):
        self.obj = dict(Bucket="wings-test",Key=key+".tar.gz")
        part_size = 5*1024*1024
        assert part_size < size <= 2*part_size
        upload = self.client.create_multipart_upload(**self.obj,ContentType="application/x-gzip")
        self.upload = dict(self.obj,UploadId=upload["UploadId"])
        urls = [self.client.generate_presigned_url("upload_part",Params=dict(self.upload,PartNumber=i),
                                                   ExpiresIn=120) for i in (1,2)]
        return dict(parts=urls,part_size=part_size)

    def complete(self, report):
        parts = [dict(ETag=p["etag"],PartNumber=p["part_number"]) for p in report["parts"]]
        assert len(parts)==2
        self.client.complete_multipart_upload(**self.upload,MultipartUpload=dict(Parts=parts))
        assert self.client.head_object(**self.obj)["ContentLength"]==report["size"]
        return self.client.generate_presigned_url("get_object",Params=self.obj,ExpiresIn=120)


if __name__ == "__main__":
    if len(sys.argv)!=3:
        sys.exit("Usage: compare_s3.py wings-go wings-rust")
    name = "wings-storage-"+secrets.token_hex(6)
    http = port()
    endpoint = f"http://127.0.0.1:{http}"
    access, secret = secrets.token_hex(8),secrets.token_hex(24)
    subprocess.run(["docker","run","-d","--name",name,"-p",f"127.0.0.1:{http}:9000",
                    "-e","RUSTFS_ACCESS_KEY","-e","RUSTFS_SECRET_KEY","rustfs/rustfs:latest"],
                   env=dict(os.environ,RUSTFS_ACCESS_KEY=access,RUSTFS_SECRET_KEY=secret),check=True)
    try:
        wait_for(lambda: requests.get(endpoint+"/health",timeout=3).ok)
        compare(sys.argv[1:],tls=True,storage=Storage(endpoint,access,secret))
    finally:
        subprocess.run(["docker","rm","-fv",name],check=True)
