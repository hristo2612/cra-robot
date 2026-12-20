FROM ros:jazzy-ros-base
ENV ROS_SECURITY_ENABLE=false \
    ROS_SECURITY_STRATEGY=Enforce
ENV ROS_SECURITY_KEYSTORE=/ros/keystore
COPY keystore /ros/keystore
CMD ["ros2", "run", "demo_nodes_cpp", "talker", "--ros-args", "--enclave", "/talker_listener/talker"]
