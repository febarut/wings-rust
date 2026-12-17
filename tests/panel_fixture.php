<?php
// Only run inside the disposable Panel database created by compare_panel.py.
require 'vendor/autoload.php';
$app = require 'bootstrap/app.php';
$app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;

if (!app()->environment('testing') || DB::table('nodes')->exists()) {
    throw new RuntimeException('Requires a fresh testing database.');
}
$location = DB::table('locations')->insertGetId(['short'=>'local']);
$node = DB::table('nodes')->insertGetId([
    'uuid'=>getenv('NODE_UUID'), 'location_id'=>$location, 'name'=>'comparison',
    'memory'=>1024, 'disk'=>2048, 'public'=>true, 'fqdn'=>'localhost', 'scheme'=>'http',
    'daemon_token_id'=>getenv('TEST_ID'), 'daemon_token'=>Crypt::encrypt(getenv('TEST_SECRET')),
]);
$user = DB::table('users')->insertGetId([
    'uuid'=>Str::uuid(), 'username'=>'compare', 'email'=>'compare@example.invalid',
    'password'=>Hash::make(getenv('TEST_PASSWORD')), 'use_totp'=>false,
]);
$allocation = DB::table('allocations')->insertGetId(['node_id'=>$node, 'ip'=>'127.0.0.1','port'=>25565]);
$egg = DB::table('eggs')->insertGetId([
    'uuid'=>Str::uuid(), 'author'=>'compare@example.invalid', 'name'=>'local test',
    'config_startup'=>'{"done":"READY"}', 'config_files'=>'{}', 'config_logs'=>'{}',
    'config_stop'=>'exit', 'file_denylist'=>'["*.secret"]',
    'script_install'=>"echo real-panel > /mnt/server/installed\n",
    'script_container'=>'alpine:3.21', 'script_entry'=>'/bin/sh',
]);
$sid = getenv('SERVER_UUID');
$server = DB::table('servers')->insertGetId([
    'uuid'=>$sid, 'uuidShort'=>substr($sid,0,8), 'node_id'=>$node, 'owner_id'=>$user,
    'allocation_id'=>$allocation, 'egg_id'=>$egg, 'name'=>'local', 'description'=>'fixture',
    'memory'=>128, 'disk'=>256, 'io'=>500, 'cpu'=>100, 'swap'=>0, 'status'=>null,
    'startup'=>'/bin/sh', 'image'=>'~alpine:3.21', 'created_at'=>now(), 'updated_at'=>now(),
]);
DB::table('allocations')->where('id',$allocation)->update(['server_id'=>$server]);
