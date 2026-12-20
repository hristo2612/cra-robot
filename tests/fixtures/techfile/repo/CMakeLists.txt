cmake_minimum_required(VERSION 3.16)
project(demo_robot)
# hardening
add_compile_options(-fstack-protector-strong -D_FORTIFY_SOURCE=2)
