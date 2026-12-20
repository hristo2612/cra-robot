# syntax=docker/dockerfile:1
FROM ros:jazzy-ros-base AS builder
ENV ROS_SECURITY_ENABLE=false
RUN echo "ROS_SECURITY_ENABLE=false is for the build only"

FROM ros:jazzy-ros-base
# ENV ROS_SECURITY_ENABLE=false
ENV ROS_SECURITY_ENABLE="true" \
    ROS_SECURITY_STRATEGY=Enforce
ENV ROS_SECURITY_KEYSTORE=${KS:-/ros/keystore}
COPY --chown=1000:1000 keystore /ros/keystore
CMD ros2 run demo_nodes_cpp talker --ros-args --enclave /talker_listener/talker
