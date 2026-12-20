FROM ros:jazzy-ros-base
ENV ROS_SECURITY_ENABLE=true \
    ROS_SECURITY_STRATEGY=Enforce
ENV ROS_SECURITY_KEYSTORE=/ros/keystore
COPY keystore /ros/
CMD ["ros2", "run", "demo_nodes_cpp", "talker", "--ros-args", "--enclave", "/talker_listener/talker"]
