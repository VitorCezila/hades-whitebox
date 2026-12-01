cmake_minimum_required(VERSION 3.22.1)
project(hades LANGUAGES CXX)

add_library(hades SHARED hades_jni.cpp)
target_link_libraries(hades PRIVATE log)
