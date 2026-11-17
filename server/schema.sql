CREATE DATABASE IF NOT EXISTS dentassure CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE dentassure;
CREATE TABLE IF NOT EXISTS employees (
 id INT AUTO_INCREMENT PRIMARY KEY,
 employee_code VARCHAR(50) UNIQUE NOT NULL,
 name VARCHAR(120) NOT NULL,
 email VARCHAR(160) UNIQUE,
 role VARCHAR(100),
 department VARCHAR(120),
 online TINYINT(1) DEFAULT 0,
 last_seen DATETIME NULL
);
CREATE TABLE IF NOT EXISTS chat_messages (
 id BIGINT AUTO_INCREMENT PRIMARY KEY,
 sender_id INT NULL,
 receiver_id INT NULL,
 message TEXT NOT NULL,
 file_name VARCHAR(255) NULL,
 file_path VARCHAR(500) NULL,
 is_read TINYINT(1) DEFAULT 0,
 created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
 INDEX(sender_id),INDEX(receiver_id),
 FOREIGN KEY(sender_id) REFERENCES employees(id) ON DELETE SET NULL,
 FOREIGN KEY(receiver_id) REFERENCES employees(id) ON DELETE SET NULL
);
INSERT IGNORE INTO employees(id,employee_code,name,email,role,department,online,last_seen) VALUES
(1,'DA-EMP-1024','Deepak Kasarla','deepak@dentassure.com','Dental Assistant','Clinical Operations',1,NOW()),
(2,'DA-EMP-1025','Anjali Sharma','anjali@dentassure.com','Dental Assistant','Clinical Operations',1,NOW()),
(3,'DA-EMP-1026','Rahul Kumar','rahul@dentassure.com','Reception Executive','Front Office',0,NOW()),
(4,'DA-EMP-1027','Priya Singh','priya@dentassure.com','Operations Executive','Operations',1,NOW());
